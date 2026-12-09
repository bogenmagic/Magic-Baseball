import os,io,csv,re,secrets,hashlib,calendar,unicodedata
from datetime import datetime,date,timedelta,timezone
from pathlib import Path
from fastapi import FastAPI,HTTPException,Depends,Request,Response
from contextlib import asynccontextmanager
from fastapi.responses import FileResponse,StreamingResponse,JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from sqlalchemy import create_engine,Column,String,Integer,Boolean,DateTime,ForeignKey,UniqueConstraint,select,text
from sqlalchemy.orm import declarative_base,sessionmaker
from sqlalchemy.types import JSON
from argon2 import PasswordHasher
from argon2.exceptions import VerificationError

P=Path(__file__).parent
if not os.getenv('DATABASE_URL'):raise RuntimeError('DATABASE_URL PostgreSQL 未設定')
engine=create_engine(os.environ['DATABASE_URL'].replace('postgres://','postgresql://',1),pool_pre_ping=True);Session=sessionmaker(engine);Base=declarative_base();ph=PasswordHasher()

DEFAULT_PARENT_PASSWORD='Magic#2026'
DEFAULT_PARENT_HASH=ph.hash(DEFAULT_PARENT_PASSWORD)

NO_EXPIRY_LABEL='不限期（未購新方案）'
ALL_CAMPUSES=['仁德學院','南英學院']
ALL_AUDIENCES=['admin','student','all']
SESSION_TYPES=['常態課程','加強班','友誼賽']
ATTENDANCE_TYPES=['常態課程','加強班']

def clean_text(raw)->str:
 if raw is None:return ''
 if isinstance(raw,float) and raw.is_integer():raw=int(raw)
 s=unicodedata.normalize('NFKC',str(raw)).strip()
 if re.fullmatch(r'\d+\.0',s):s=s[:-2]
 return s

def normalize_session_type(raw:str|None)->str:
 t=clean_text(raw)
 if t in SESSION_TYPES:return t
 return '常態課程'

def normalize_attendance_type(raw:str|None)->str:
 t=clean_text(raw)
 if t in ATTENDANCE_TYPES:return t
 return '常態課程'

def student_number_sort_key(num_raw):
 s=clean_text(num_raw)
 if not s:
  return (2,float('inf'),'')
 if re.fullmatch(r'\d+(\.\d+)?',s):
  return (0,float(s),s)
 return (1,0.0,s)

def normalize_phone(raw)->str:
 s=clean_text(raw)
 if not s:return ''
 s=re.split(r'[/,、;；\n]',s)[0].strip()
 digits=re.sub(r'\D','',s)
 if digits.startswith('8860') and len(digits)==13:digits=digits[3:]
 elif digits.startswith('886') and len(digits)==12:digits='0'+digits[3:]
 elif len(digits)==9 and digits.startswith('9'):digits='0'+digits
 return digits

def parse_iso_date(raw)->str:
 if isinstance(raw,(date,datetime)):
  return raw.date().isoformat() if isinstance(raw,datetime) else raw.isoformat()
 if isinstance(raw,(int,float)):
  num_str=str(int(raw))
  if len(num_str)==8 and num_str.startswith(('19','20')):
   s=f'{num_str[:4]}-{num_str[4:6]}-{num_str[6:8]}'
   date.fromisoformat(s)
   return s
  if len(num_str)==7 and num_str.startswith('1'):
   y=int(num_str[:3])+1911
   s=f'{y:04d}-{int(num_str[3:5]):02d}-{int(num_str[5:7]):02d}'
   date.fromisoformat(s)
   return s
  return (date(1899,12,30)+timedelta(days=int(raw))).isoformat()
 s=clean_text(raw)
 if not s:
  raise ValueError('日期為空')
 s=s.split(' ')[0].replace('/','-').replace('.','-')
 s=re.sub(r'^民國','',s)
 parts=s.split('-')
 if len(parts)==3:
  y=int(parts[0])
  if 1<=y<1911:
   y+=1911
  s=f'{y:04d}-{int(parts[1]):02d}-{int(parts[2]):02d}'
 elif len(parts)==1 and len(s)==8 and s.isdigit():
  s=f'{s[:4]}-{s[4:6]}-{s[6:8]}'
 elif len(parts)==1 and len(s)==7 and s.isdigit():
  s=f'{int(s[:3])+1911:04d}-{int(s[3:5]):02d}-{int(s[5:7]):02d}'
 date.fromisoformat(s)
 return s

def normalize_campus_alias(raw:str)->str:
 c=clean_text(raw)
 alias_map={
  '仁德':'仁德學院',
  '仁德館':'仁德學院',
  '仁德分館':'仁德學院',
  '南英':'南英學院',
  '南英館':'南英學院',
  '南英分館':'南英學院',
 }
 return alias_map.get(c,c)

def normalize_plan_alias(raw:str)->str:
 p=clean_text(raw).upper().replace('方案','').strip()
 if p in ('A','11','11堂'):return 'A'
 if p in ('B','12','12堂'):return 'B'
 return p

def normalize_student_type(raw:str)->str:
 st=clean_text(raw)
 if not st or st in ('新生','新學員','新'):return '新生'
 if st in ('舊生','舊學員','舊'):return '舊生'
 return st

def is_valid_iso_date(s:str)->bool:
 if not s:return False
 try:
  date.fromisoformat(s)
  return True
 except ValueError:
  return False

def tw_today()->str:
 return datetime.now(timezone(timedelta(hours=8))).date().isoformat()

def tw_now_str()->str:
 return datetime.now(timezone(timedelta(hours=8))).strftime('%Y-%m-%d %H:%M')

def now():return datetime.now(timezone.utc)
def uid():return secrets.token_hex(12)
def digest(t):return hashlib.sha256(t.encode()).hexdigest()
def month(s,n):
 d=date.fromisoformat(s);y=d.year+(d.month-1+n)//12;m=(d.month-1+n)%12+1;return date(y,m,min(d.day,calendar.monthrange(y,m)[1])).isoformat()
def strong(p):return len(p)>=10 and all(re.search(x,p) for x in ['[A-Z]','[a-z]','[0-9]','[^A-Za-z0-9]'])
def pwcheck(p):
 if not strong(p):raise HTTPException(400,'密碼至少10碼，需含大小寫、數字及特殊符號')

def normalize_campuses(raw)->list[str]:
 if not raw:return list(ALL_CAMPUSES)
 valid=[c for c in ALL_CAMPUSES if c in raw]
 return valid if valid else list(ALL_CAMPUSES)

def user_campuses(u)->list[str]:
 if u.role=='superadmin':return list(ALL_CAMPUSES)
 return normalize_campuses(u.campuses)

def check_campus_access(u,campus:str):
 if u.role=='superadmin':return
 if campus not in user_campuses(u):
  raise HTTPException(403,f'您沒有「{campus}」的管理權限')

class User(Base):
 __tablename__='users';id=Column(String,primary_key=True,default=uid);username=Column(String,unique=True);name=Column(String);password_hash=Column(String);password_plain=Column('password_plain',String,default='');role=Column(String);active=Column(Boolean,default=True);student_id=Column(String);campuses=Column('campuses',JSON,default=lambda:list(ALL_CAMPUSES))
class Student(Base):
 __tablename__='students';id=Column(String,primary_key=True,default=uid);name=Column(String);number=Column(String);campus=Column(String);parentName=Column(String);parentPhone=Column(String);studentType=Column(String);planType=Column(String);purchaseDate=Column(String);expiryDate=Column(String);totalClasses=Column(Integer);remainingClasses=Column(Integer);legacyClasses=Column('legacy_classes',Integer,default=0);totalLeaves=Column(Integer);remainingLeaves=Column(Integer);equipment=Column(JSON)
class Attendance(Base):
 __tablename__='attendance';id=Column(String,primary_key=True,default=uid);student_id=Column(String,ForeignKey('students.id'));date=Column(String);campus=Column(String);sessionType=Column('session_type',String,default='常態課程');status=Column(String);note=Column(String);deductedFrom=Column('deducted_from',String,default='plan')
class Renewal(Base):
 __tablename__='renewals';id=Column(String,primary_key=True,default=uid);student_id=Column(String,ForeignKey('students.id'));planType=Column(String);bankLast5=Column(String);requestTime=Column(String);status=Column(String);confirmTime=Column(String);prevExpiryDate=Column(String);newExpiryDate=Column(String)
class Announcement(Base):
 __tablename__='announcements';id=Column(String,primary_key=True,default=uid);title=Column(String);content=Column(String);campus=Column(String,default='ALL');audience=Column('audience',String,default='all');pinned=Column(Boolean,default=False);author=Column(String);createdAt=Column('created_at',String)
class Audit(Base):
 __tablename__='audit';id=Column(String,primary_key=True,default=uid);actor=Column(String);action=Column(String);student_id=Column(String);detail=Column(String);time=Column(DateTime(timezone=True),default=now)
class SessionToken(Base):
 __tablename__='sessions';token_hash=Column(String,primary_key=True);user_id=Column(String,ForeignKey('users.id'));expires=Column(DateTime(timezone=True))
class SystemSetting(Base):
 __tablename__='system_settings';key=Column(String,primary_key=True);value=Column(String,default='')
class CourseSession(Base):
 __tablename__='course_sessions';id=Column(String,primary_key=True,default=uid);date=Column(String);campus=Column(String,default='ALL');sessionType=Column('session_type',String,default='常態課程');title=Column(String,default='');location=Column('location',String,default='');timeSlot=Column('time_slot',String,default='');maxStudents=Column('max_students',Integer,default=0);isOpen=Column('is_open',Boolean,default=True);createdBy=Column('created_by',String,default='');createdAt=Column('created_at',String,default='')
class CourseBooking(Base):
 __tablename__='course_bookings';id=Column(String,primary_key=True,default=uid);session_id=Column(String,ForeignKey('course_sessions.id'));student_id=Column(String,ForeignKey('students.id'));bookedAt=Column('booked_at',String,default='');__table_args__=(UniqueConstraint('session_id','student_id'),)

def ensure_schema():
 Base.metadata.create_all(engine)
 with engine.begin() as conn:
  conn.execute(text("ALTER TABLE students ADD COLUMN IF NOT EXISTS legacy_classes INTEGER DEFAULT 0"))
  conn.execute(text("UPDATE students SET legacy_classes = 0 WHERE legacy_classes IS NULL"))
  conn.execute(text("ALTER TABLE attendance ADD COLUMN IF NOT EXISTS deducted_from VARCHAR DEFAULT 'plan'"))
  conn.execute(text("UPDATE attendance SET deducted_from = 'plan' WHERE deducted_from IS NULL"))
  conn.execute(text("ALTER TABLE attendance ADD COLUMN IF NOT EXISTS session_type VARCHAR DEFAULT '常態課程'"))
  conn.execute(text("UPDATE attendance SET session_type = '常態課程' WHERE session_type IS NULL OR session_type = ''"))
  conn.execute(text("ALTER TABLE attendance DROP CONSTRAINT IF EXISTS attendance_student_id_date_key"))
  conn.execute(text("DROP INDEX IF EXISTS attendance_student_id_date_key"))
  conn.execute(text("CREATE UNIQUE INDEX IF NOT EXISTS uq_attendance_student_date_type ON attendance (student_id, date, session_type)"))
  conn.execute(text("ALTER TABLE users ADD COLUMN IF NOT EXISTS password_plain VARCHAR DEFAULT ''"))
  conn.execute(text("UPDATE users SET password_plain = '' WHERE password_plain IS NULL"))
  conn.execute(text("ALTER TABLE users ADD COLUMN IF NOT EXISTS campuses JSON"))
  conn.execute(text("ALTER TABLE announcements ADD COLUMN IF NOT EXISTS audience VARCHAR DEFAULT 'all'"))
  conn.execute(text("UPDATE announcements SET audience = 'all' WHERE audience IS NULL OR audience = ''"))
  conn.execute(text("ALTER TABLE course_sessions ADD COLUMN IF NOT EXISTS location VARCHAR DEFAULT ''"))
  conn.execute(text("UPDATE course_sessions SET location = '' WHERE location IS NULL"))
  conn.execute(text("INSERT INTO system_settings (key, value) VALUES ('booking_enabled', '1') ON CONFLICT (key) DO NOTHING"))
  conn.execute(text("INSERT INTO system_settings (key, value) VALUES ('line_enabled', '0') ON CONFLICT (key) DO NOTHING"))
  conn.execute(text("INSERT INTO system_settings (key, value) VALUES ('line_url', '') ON CONFLICT (key) DO NOTHING"))
  conn.execute(text("INSERT INTO system_settings (key, value) VALUES ('line_label', '加入官方 LINE 聯繫') ON CONFLICT (key) DO NOTHING"))

def get_setting_str(db,key:str,default:str='')->str:
 row=db.get(SystemSetting,key)
 return row.value if row and row.value is not None else default

def set_setting_str(db,key:str,value:str):
 row=db.get(SystemSetting,key)
 if not row:
  db.add(SystemSetting(key=key,value=value))
 else:
  row.value=value

def get_booking_enabled(db)->bool:
 return get_setting_str(db,'booking_enabled','1')=='1'

def get_all_settings_dict(db)->dict:
 return {
  'bookingEnabled':get_booking_enabled(db),
  'lineEnabled':get_setting_str(db,'line_enabled','0')=='1',
  'lineUrl':get_setting_str(db,'line_url',''),
  'lineLabel':get_setting_str(db,'line_label','加入官方 LINE 聯繫') or '加入官方 LINE 聯繫'
 }

def dbdep():
 with Session() as db:yield db

def auth(request:Request,db=Depends(dbdep)):
 t=request.cookies.get('magic_session');s=db.get(SessionToken,digest(t)) if t else None
 if not s or s.expires<now():raise HTTPException(401,'請重新登入')
 u=db.get(User,s.user_id)
 if not u or not u.active:raise HTTPException(401,'帳號已停用')
 return u

def parent_students(db,u)->list[Student]:
 phone=normalize_phone(u.username) or clean_text(u.username)
 sts=db.scalars(select(Student).where(Student.parentPhone==phone)).all()
 if not sts and u.student_id:
  fallback=db.get(Student,u.student_id)
  if fallback:sts=[fallback]
 sts.sort(key=lambda s:(student_number_sort_key(s.number),s.campus or '',s.name or ''))
 return sts

def find_parent_account(db,st:Student)->User|None:
 phone=normalize_phone(st.parentPhone) or clean_text(st.parentPhone)
 acc=db.scalars(select(User).where(User.username==phone,User.role=='parent')).first() if phone else None
 if not acc:
  acc=db.scalars(select(User).where(User.student_id==st.id,User.role=='parent')).first()
 return acc

def roles(u,*allowed):
 if u.role not in allowed:raise HTTPException(403,'權限不足')
def own(db,u,sid):
 if u.role=='parent':
  allowed_ids={s.id for s in parent_students(db,u)}
  if sid not in allowed_ids:raise HTTPException(403,'無權讀取')
def log(db,u,action,sid='',detail=''):db.add(Audit(actor=u.username,action=action,student_id=sid,detail=detail))
def eqdefault():return {k:{'size':'','issued':False,'date':''} for k in ['jersey','pants','practiceShirt','hat','belt','towel']}

def student(db,sid,lock=False,u=None):
 q=select(Student).where(Student.id==sid)
 if lock:q=q.with_for_update()
 s=db.scalars(q).first()
 if not s:raise HTTPException(404,'學員不存在')
 if u and u.role=='admin':
  check_campus_access(u,s.campus)
 return s

def public(db,s,viewer=None,parent_acc:User|None=None):
 eq={**eqdefault(),**(s.equipment or {})};n=sum(bool(eq[k].get('issued')) for k in eqdefault());eq['status']='已領取' if n==6 else '部分領取' if n else '未領取'
 a=db.scalars(select(Attendance).where(Attendance.student_id==s.id).order_by(Attendance.date.desc(),Attendance.sessionType.asc())).all();r=db.scalars(select(Renewal).where(Renewal.student_id==s.id).order_by(Renewal.requestTime.desc())).all()
 leg=int(s.legacyClasses or 0)
 rem=int(s.remainingClasses or 0)
 plan_rem=max(0,rem-leg)
 data={k:getattr(s,k) for k in ['id','name','number','campus','parentName','parentPhone','studentType','planType','purchaseDate','expiryDate','totalClasses','remainingClasses','totalLeaves','remainingLeaves']}
 data['legacyClasses']=leg
 data['planRemainingClasses']=plan_rem
 if viewer and viewer.role in ('admin','superadmin'):
  acc=parent_acc if parent_acc is not None else find_parent_account(db,s)
  data['parentActive']=bool(acc and acc.active)
  data['parentHasAccount']=bool(acc)
  if viewer.role=='superadmin':
   data['parentPassword']=(acc.password_plain if acc and acc.password_plain else '')
 return {**data,'equipment':eq,'attendanceHistory':[{**{k:getattr(x,k) for k in ['id','date','campus','status','note','deductedFrom']},'sessionType':x.sessionType or '常態課程'} for x in a],'renewalRequests':[{k:getattr(x,k) for k in ['id','planType','bankLast5','requestTime','status','confirmTime','prevExpiryDate','newExpiryDate']} for x in r]}

@asynccontextmanager
async def lifespan(app):
 ensure_schema()
 initial=os.getenv('BOOTSTRAP_ADMIN_PASSWORD','')
 if initial:
  if not strong(initial):raise RuntimeError('BOOTSTRAP_ADMIN_PASSWORD 密碼強度不足')
  with Session() as db:
   u=db.scalars(select(User).where(User.role=='superadmin')).first()
   if not u:
    db.add(User(username=os.getenv('BOOTSTRAP_ADMIN_USERNAME','superadmin'),name='超級管理員',password_hash=ph.hash(initial),password_plain='',role='superadmin',active=True,campuses=list(ALL_CAMPUSES)));db.commit()
   elif os.getenv('FORCE_RESET_SUPERADMIN')=='1':
    u.password_hash=ph.hash(initial)
    u.active=True
    for sess in db.scalars(select(SessionToken).where(SessionToken.user_id==u.id)).all():db.delete(sess)
    db.add(Audit(actor='system',action='force_reset_superadmin',student_id='',detail=u.username))
    db.commit()
 yield

app=FastAPI(docs_url=None,redoc_url=None,lifespan=lifespan)

@app.middleware('http')
async def protect_mutations(request:Request,call_next):
 if request.method in ('POST','PUT','PATCH','DELETE') and request.url.path.startswith('/api/'):
  origin=request.headers.get('origin')
  if origin:
   from urllib.parse import urlparse
   host=urlparse(origin).netloc.lower()
   allowed={request.headers.get('host','').lower(),os.getenv('RENDER_EXTERNAL_HOSTNAME','').lower()}
   if host not in allowed or (urlparse(origin).scheme!='https' and os.getenv('RENDER')=='true'):
    return JSONResponse({'detail':'來源網域不符（Origin not allowed），請重新整理頁面後再試'},status_code=403)
 return await call_next(request)

(P/'static').mkdir(exist_ok=True)
app.mount('/static',StaticFiles(directory=P/'static',check_dir=False),name='static')

@app.get('/healthz')
def healthz():
 with engine.connect() as conn:conn.execute(select(1))
 return {'status':'ok'}

@app.get('/')
def index():
 target=P/'static'/'index.html'
 if not target.exists() and (P/'index.html').exists():target=P/'index.html'
 return FileResponse(target)

class Login(BaseModel):username:str;password:str
@app.post('/api/login')
def login(p:Login,response:Response,db=Depends(dbdep)):
 raw_u=clean_text(p.username)
 phone_u=normalize_phone(raw_u)
 u=db.scalars(select(User).where(User.username==raw_u)).first()
 if not u and phone_u and phone_u!=raw_u:
  u=db.scalars(select(User).where(User.username==phone_u)).first()
 if not u:
  raise HTTPException(401,'帳號或密碼錯誤')
 if not u.active:
  raise HTTPException(403,'此帳號目前為「停用」狀態，請聯繫超級管理員啟用後再登入')
 try:
  if not ph.verify(u.password_hash,p.password):raise ValueError()
 except (ValueError,VerificationError):raise HTTPException(401,'帳號或密碼錯誤')
 t=secrets.token_urlsafe(40);db.add(SessionToken(token_hash=digest(t),user_id=u.id,expires=now()+timedelta(hours=12)));db.commit();response.set_cookie('magic_session',t,httponly=True,secure=os.getenv('COOKIE_SECURE','1')=='1',samesite='lax',max_age=43200);return {'role':u.role,'name':u.name,'username':u.username,'campuses':user_campuses(u)}

@app.post('/api/logout')
def logout(request:Request,response:Response,db=Depends(dbdep)):
 t=request.cookies.get('magic_session');s=db.get(SessionToken,digest(t)) if t else None
 if s:db.delete(s);db.commit()
 response.delete_cookie('magic_session');return {'ok':True}

@app.get('/api/me')
def me(u=Depends(auth)):return {'role':u.role,'name':u.name,'username':u.username,'campuses':user_campuses(u)}

# ==================== 系統功能開關 & LINE 連結設定 ====================
@app.get('/api/public-config')
def get_public_config(db=Depends(dbdep)):
 enabled=get_setting_str(db,'line_enabled','0')=='1'
 url=get_setting_str(db,'line_url','')
 label=get_setting_str(db,'line_label','加入官方 LINE 聯繫') or '加入官方 LINE 聯繫'
 return {'lineEnabled':bool(enabled and url),'lineUrl':url if enabled else '','lineLabel':label}

@app.get('/api/settings')
def get_settings(db=Depends(dbdep),u=Depends(auth)):
 return get_all_settings_dict(db)

class SettingUpdate(BaseModel):
 bookingEnabled:bool|None=None
 lineEnabled:bool|None=None
 lineUrl:str|None=None
 lineLabel:str|None=None

@app.patch('/api/settings')
def update_settings(p:SettingUpdate,db=Depends(dbdep),u=Depends(auth)):
 roles(u,'admin','superadmin')
 details=[]
 if p.bookingEnabled is not None:
  val='1' if p.bookingEnabled else '0'
  set_setting_str(db,'booking_enabled',val)
  details.append(f'booking_enabled={val}')
 if p.lineUrl is not None:
  url=(p.lineUrl or '').strip()
  if url and not re.match(r'^https?://',url,re.IGNORECASE):
   raise HTTPException(400,'LINE 連結網址須以 http:// 或 https:// 開頭')
  set_setting_str(db,'line_url',url[:500])
  details.append('line_url_updated')
 if p.lineLabel is not None:
  lbl=clean_text(p.lineLabel)[:40] or '加入官方 LINE 聯繫'
  set_setting_str(db,'line_label',lbl)
  details.append(f'line_label={lbl}')
 if p.lineEnabled is not None:
  if p.lineEnabled:
   cur_url=(p.lineUrl if p.lineUrl is not None else get_setting_str(db,'line_url','')).strip()
   if not cur_url:
    raise HTTPException(400,'請先設定 LINE 連結網址，再開啟顯示功能')
  val='1' if p.lineEnabled else '0'
  set_setting_str(db,'line_enabled',val)
  details.append(f'line_enabled={val}')
 log(db,u,'update_settings',detail=';'.join(details))
 db.commit()
 return get_all_settings_dict(db)

# ==================== 課程/加強班/友誼賽預約 ====================
def session_to_att_type(cs_type:str|None)->str:
 return '加強班' if clean_text(cs_type)=='加強班' else '常態課程'

def serialize_course_session(db,cs:CourseSession,u):
 bookings=db.scalars(select(CourseBooking).where(CourseBooking.session_id==cs.id)).all()
 st_map={s.id:s for s in db.scalars(select(Student).where(Student.id.in_([b.student_id for b in bookings]))).all()} if bookings else {}
 target_att_type=session_to_att_type(cs.sessionType)
 att_rows=db.scalars(select(Attendance).where(Attendance.date==cs.date)).all()
 att_map={}
 for a in att_rows:
  a_type=normalize_attendance_type(a.sessionType)
  if a_type==target_att_type:
   att_map[a.student_id]=a
 booked_list=[]
 for b in bookings:
  st=st_map.get(b.student_id)
  if not st:continue
  if u.role=='admin' and st.campus not in user_campuses(u):continue
  att=att_map.get(st.id)
  booked_list.append({
   'bookingId':b.id,
   'studentId':st.id,
   'studentName':st.name,
   'number':st.number or '',
   'campus':st.campus,
   'remainingClasses':int(st.remainingClasses or 0),
   'remainingLeaves':int(st.remainingLeaves or 0),
   'bookedAt':b.bookedAt or '',
   'attendanceStatus':att.status if att else '',
   'attendanceSessionType':target_att_type
  })
 booked_list.sort(key=lambda x:(x['campus'],student_number_sort_key(x['number']),x['studentName']))
 my_booked_ids=[]
 if u.role=='parent':
  p_ids={s.id for s in parent_students(db,u)}
  my_booked_ids=[b.student_id for b in bookings if b.student_id in p_ids]
 my_booked=len(my_booked_ids)>0
 return {
  'id':cs.id,
  'date':cs.date,
  'campus':cs.campus or 'ALL',
  'sessionType':cs.sessionType or '常態課程',
  'attendanceSessionType':target_att_type,
  'title':cs.title or '',
  'location':cs.location or '',
  'timeSlot':cs.timeSlot or '',
  'maxStudents':int(cs.maxStudents or 0),
  'isOpen':bool(cs.isOpen),
  'createdBy':cs.createdBy or '',
  'createdAt':cs.createdAt or '',
  'bookedCount':len(bookings),
  'myBooked':my_booked,
  'myBookedStudentIds':my_booked_ids,
  'bookedStudents':booked_list if u.role!='parent' else []
 }

@app.get('/api/course-sessions')
def list_course_sessions(db=Depends(dbdep),u=Depends(auth)):
 enabled=get_booking_enabled(db)
 rows=db.scalars(select(CourseSession).order_by(CourseSession.date.desc(),CourseSession.timeSlot.asc())).all()
 if u.role=='parent':
  if not enabled:
   return {'enabled':False,'sessions':[]}
  my_campuses={s.campus for s in parent_students(db,u)}
  today_s=tw_today()
  rows=[r for r in rows if (r.campus=='ALL' or r.campus in my_campuses) and r.date>=today_s]
  rows.sort(key=lambda r:(r.date,r.timeSlot or ''))
 elif u.role=='admin':
  ac=user_campuses(u)
  rows=[r for r in rows if r.campus in ('ALL',*ac)]
 return {'enabled':enabled,'sessions':[serialize_course_session(db,r,u) for r in rows]}

class CourseSessionIn(BaseModel):
 date:str
 campus:str='ALL'
 sessionType:str='常態課程'
 title:str=''
 location:str=''
 timeSlot:str=''
 maxStudents:int=0
 isOpen:bool=True

def validate_course_session_in(u,p:CourseSessionIn):
 try:
  dt_str=parse_iso_date(p.date)
 except (ValueError,TypeError):
  raise HTTPException(400,'日期格式錯誤，請使用 YYYY-MM-DD')
 stype=clean_text(p.sessionType) or '常態課程'
 if stype not in SESSION_TYPES:
  raise HTTPException(400,'場次類型須為「常態課程」、「加強班」或「友誼賽」')
 target=clean_text(p.campus) or 'ALL'
 if target=='ALL':
  if u.role=='admin':
   ac=user_campuses(u)
   if len(ac)<len(ALL_CAMPUSES):
    target=ac[0]
 elif target not in ALL_CAMPUSES:
  raise HTTPException(400,'分館選擇錯誤')
 elif u.role=='admin' and target not in user_campuses(u):
  raise HTTPException(403,f'您沒有「{target}」的開課權限')
 max_s=int(p.maxStudents or 0)
 if max_s<0:raise HTTPException(400,'人數上限不可為負數')
 return dt_str,target,stype,clean_text(p.title)[:100] or stype,clean_text(p.location)[:100],clean_text(p.timeSlot)[:40],max_s

@app.post('/api/course-sessions')
def create_course_session(p:CourseSessionIn,db=Depends(dbdep),u=Depends(auth)):
 roles(u,'admin','superadmin')
 dt_str,target,stype,title,location,time_slot,max_s=validate_course_session_in(u,p)
 cs=CourseSession(
  date=dt_str,
  campus=target,
  sessionType=stype,
  title=title,
  location=location,
  timeSlot=time_slot,
  maxStudents=max_s,
  isOpen=bool(p.isOpen),
  createdBy=u.name or u.username,
  createdAt=tw_now_str()
 )
 db.add(cs)
 log(db,u,'create_course_session',detail=f'{dt_str} {target} {stype} {location}'.strip())
 db.commit()
 return {'id':cs.id}

@app.patch('/api/course-sessions/{csid}')
def update_course_session(csid:str,p:CourseSessionIn,db=Depends(dbdep),u=Depends(auth)):
 roles(u,'admin','superadmin')
 cs=db.get(CourseSession,csid)
 if not cs:raise HTTPException(404,'場次不存在')
 if u.role=='admin' and cs.campus not in ('ALL',*user_campuses(u)):
  raise HTTPException(403,'無權編輯此場次')
 dt_str,target,stype,title,location,time_slot,max_s=validate_course_session_in(u,p)
 cs.date=dt_str
 cs.campus=target
 cs.sessionType=stype
 cs.title=title
 cs.location=location
 cs.timeSlot=time_slot
 cs.maxStudents=max_s
 cs.isOpen=bool(p.isOpen)
 log(db,u,'update_course_session',detail=f'{dt_str} {target} {title} {location}'.strip())
 db.commit()
 return {'ok':True}

@app.patch('/api/course-sessions/{csid}/toggle')
def toggle_course_session(csid:str,db=Depends(dbdep),u=Depends(auth)):
 roles(u,'admin','superadmin')
 cs=db.get(CourseSession,csid)
 if not cs:raise HTTPException(404,'場次不存在')
 if u.role=='admin' and cs.campus not in ('ALL',*user_campuses(u)):
  raise HTTPException(403,'無權操作此場次')
 cs.isOpen=not bool(cs.isOpen)
 log(db,u,'toggle_course_session',detail=f'{cs.date} {cs.title} -> open={cs.isOpen}')
 db.commit()
 return {'ok':True,'isOpen':cs.isOpen}

@app.delete('/api/course-sessions/{csid}')
def delete_course_session(csid:str,db=Depends(dbdep),u=Depends(auth)):
 roles(u,'admin','superadmin')
 cs=db.get(CourseSession,csid)
 if not cs:raise HTTPException(404,'場次不存在')
 if u.role=='admin' and cs.campus not in ('ALL',*user_campuses(u)):
  raise HTTPException(403,'無權刪除此場次')
 for b in db.scalars(select(CourseBooking).where(CourseBooking.session_id==csid)).all():
  db.delete(b)
 log(db,u,'delete_course_session',detail=f'{cs.date} {cs.title}')
 db.delete(cs)
 db.commit()
 return {'ok':True}

class AdminAddBookingIn(BaseModel):
 studentId:str
 autoCheckinPresent:bool=False

@app.post('/api/course-sessions/{csid}/admin-book')
def admin_add_booking(csid:str,p:AdminAddBookingIn,db=Depends(dbdep),u=Depends(auth)):
 roles(u,'admin','superadmin')
 cs=db.scalars(select(CourseSession).where(CourseSession.id==csid).with_for_update()).first()
 if not cs:raise HTTPException(404,'找不到該課程場次')
 if u.role=='admin' and cs.campus not in ('ALL',*user_campuses(u)):
  raise HTTPException(403,'無權操作此場次')
 st=student(db,p.studentId,lock=True,u=u)
 if cs.campus not in ('ALL',st.campus):
  raise HTTPException(400,f'學員「{st.name}」所屬為{st.campus}，與此場次分館不符')
 existing=db.scalars(select(CourseBooking).where(CourseBooking.session_id==csid,CourseBooking.student_id==st.id)).first()
 if existing:
  raise HTTPException(409,f'「{st.name}」已在此場次預約名單中')
 db.add(CourseBooking(session_id=csid,student_id=st.id,bookedAt=f'{tw_now_str()} (管理員新增)'))
 log(db,u,'admin_add_booking',st.id,f'{cs.date} [{cs.sessionType}] {cs.title}')
 if p.autoCheckinPresent:
  att_type=session_to_att_type(cs.sessionType)
  if not db.scalars(select(Attendance).where(Attendance.student_id==st.id,Attendance.date==cs.date,Attendance.sessionType==att_type)).first():
   if int(st.remainingClasses or 0)<1:
    raise HTTPException(409,f'「{st.name}」剩餘堂數不足，無法同時登記到課')
   leg=int(st.legacyClasses or 0)
   if leg>0:
    st.legacyClasses=leg-1
    deducted_from='legacy'
   else:
    deducted_from='plan'
   st.remainingClasses=int(st.remainingClasses)-1
   db.add(Attendance(student_id=st.id,date=cs.date,campus=st.campus,sessionType=att_type,status='present',note='',deductedFrom=deducted_from))
   log(db,u,'attendance',st.id,f'{att_type}:present:{deducted_from}')
 db.commit()
 return {'ok':True}

@app.delete('/api/course-sessions/{csid}/admin-book/{sid}')
def admin_remove_booking(csid:str,sid:str,db=Depends(dbdep),u=Depends(auth)):
 roles(u,'admin','superadmin')
 cs=db.get(CourseSession,csid)
 if not cs:raise HTTPException(404,'找不到該課程場次')
 if u.role=='admin' and cs.campus not in ('ALL',*user_campuses(u)):
  raise HTTPException(403,'無權操作此場次')
 st=student(db,sid,u=u)
 existing=db.scalars(select(CourseBooking).where(CourseBooking.session_id==csid,CourseBooking.student_id==st.id)).first()
 if not existing:raise HTTPException(404,'該學員不在此場次名單中')
 att_type=session_to_att_type(cs.sessionType)
 if db.scalars(select(Attendance).where(Attendance.student_id==st.id,Attendance.date==cs.date,Attendance.sessionType==att_type)).first():
  raise HTTPException(409,f'該學員當日「{att_type}」已點名，請先按「取消重設」點名狀態後再移除預約')
 db.delete(existing)
 log(db,u,'admin_remove_booking',st.id,f'{cs.date} [{cs.sessionType}] {cs.title}')
 db.commit()
 return {'ok':True}

class ParentBookIn(BaseModel):
 studentId:str|None=None

@app.post('/api/course-sessions/{csid}/book')
def book_course_session(csid:str,p:ParentBookIn|None=None,db=Depends(dbdep),u=Depends(auth)):
 roles(u,'parent')
 if not get_booking_enabled(db):
  raise HTTPException(403,'目前尚未開放線上預約上課功能')
 cs=db.scalars(select(CourseSession).where(CourseSession.id==csid).with_for_update()).first()
 if not cs:raise HTTPException(404,'找不到該課程場次')
 if not cs.isOpen:raise HTTPException(409,'此場次已關閉報名')
 if cs.date<tw_today():raise HTTPException(400,'無法預約已過去的日期')
 my_sts=parent_students(db,u)
 if not my_sts:raise HTTPException(404,'找不到學員資料')
 target_sid=(p.studentId if p and p.studentId else (my_sts[0].id if len(my_sts)==1 else ''))
 if not target_sid:raise HTTPException(400,'請選擇要預約上課的學員')
 st=next((x for x in my_sts if x.id==target_sid),None)
 if not st:raise HTTPException(403,'無權為此學員預約')
 if cs.campus not in ('ALL',st.campus):
  raise HTTPException(403,'此場次不開放給該學員所屬分館')
 existing=db.scalars(select(CourseBooking).where(CourseBooking.session_id==csid,CourseBooking.student_id==st.id)).first()
 if existing:raise HTTPException(409,f'「{st.name}」已預約此場次')
 current_count=len(db.scalars(select(CourseBooking).where(CourseBooking.session_id==csid)).all())
 if int(cs.maxStudents or 0)>0 and current_count>=int(cs.maxStudents):
  raise HTTPException(409,'此場次預約人數已額滿')
 db.add(CourseBooking(session_id=csid,student_id=st.id,bookedAt=tw_now_str()))
 log(db,u,'book_course_session',st.id,f'{cs.date} [{cs.sessionType}] {cs.title}')
 db.commit()
 return {'ok':True}

@app.delete('/api/course-sessions/{csid}/book')
def cancel_book_course_session(csid:str,studentId:str|None=None,db=Depends(dbdep),u=Depends(auth)):
 roles(u,'parent')
 cs=db.get(CourseSession,csid)
 if not cs:raise HTTPException(404,'找不到該課程場次')
 my_sts=parent_students(db,u)
 if not my_sts:raise HTTPException(404,'找不到學員資料')
 if studentId:
  st=next((x for x in my_sts if x.id==studentId),None)
  if not st:raise HTTPException(403,'無權操作此學員')
  existing=db.scalars(select(CourseBooking).where(CourseBooking.session_id==csid,CourseBooking.student_id==st.id)).first()
 else:
  existing=db.scalars(select(CourseBooking).where(CourseBooking.session_id==csid,CourseBooking.student_id.in_([x.id for x in my_sts]))).first()
  st=next((x for x in my_sts if existing and x.id==existing.student_id),None)
 if not existing or not st:raise HTTPException(404,'尚未預約此場次')
 att_type=session_to_att_type(cs.sessionType)
 if db.scalars(select(Attendance).where(Attendance.student_id==st.id,Attendance.date==cs.date,Attendance.sessionType==att_type)).first():
  raise HTTPException(409,f'「{st.name}」當日教練已完成點名，無法直接取消預約，請聯繫教練')
 db.delete(existing)
 log(db,u,'cancel_book_course_session',st.id,f'{cs.date} [{cs.sessionType}] {cs.title}')
 db.commit()
 return {'ok':True}
# =====================================================================

# ==================== 公告系統（分館 × 群組 × 置頂） ====================
def validate_announcement_scope(u,campus_raw:str,audience_raw:str):
 aud=clean_text(audience_raw) or 'all'
 if aud not in ALL_AUDIENCES:
  raise HTTPException(400,'公告群組錯誤（須為 admin、student 或 all）')
 target=clean_text(campus_raw) or 'ALL'
 if target=='ALL':
  if u.role=='admin':
   ac=user_campuses(u)
   if len(ac)<len(ALL_CAMPUSES):
    target=ac[0]
 elif target not in ALL_CAMPUSES:
  raise HTTPException(400,'學院選擇錯誤（須為 ALL、仁德學院 或 南英學院）')
 elif u.role=='admin' and target not in user_campuses(u):
  raise HTTPException(403,f'您沒有「{target}」的公告發佈權限')
 return target,aud

@app.get('/api/announcements')
def list_announcements(db=Depends(dbdep),u=Depends(auth)):
 rows=db.scalars(select(Announcement).order_by(Announcement.pinned.desc(),Announcement.createdAt.desc())).all()
 if u.role=='parent':
  my_campuses={s.campus for s in parent_students(db,u)}
  rows=[r for r in rows if (r.campus=='ALL' or r.campus in my_campuses) and ((r.audience or 'all') in ('student','all'))]
 elif u.role=='admin':
  ac=user_campuses(u)
  rows=[r for r in rows if r.campus in ('ALL',*ac)]
 return [{
  'id':r.id,
  'title':r.title,
  'content':r.content,
  'campus':r.campus or 'ALL',
  'audience':r.audience or 'all',
  'pinned':bool(r.pinned),
  'author':r.author or '',
  'createdAt':r.createdAt or ''
 } for r in rows]

class AnnouncementIn(BaseModel):
 title:str
 content:str
 campus:str='ALL'
 audience:str='all'
 pinned:bool=False

@app.post('/api/announcements')
def create_announcement(p:AnnouncementIn,db=Depends(dbdep),u=Depends(auth)):
 roles(u,'admin','superadmin')
 title=clean_text(p.title)
 content=(p.content or '').strip()
 if not title or not content:
  raise HTTPException(400,'請填寫公告標題與內容')
 target,aud=validate_announcement_scope(u,p.campus,p.audience)
 ann=Announcement(title=title[:120],content=content[:3000],campus=target,audience=aud,pinned=bool(p.pinned),author=u.name or u.username,createdAt=tw_now_str())
 db.add(ann)
 log(db,u,'add_announcement',detail=f'{target}/{aud}: {title[:30]}')
 db.commit()
 return {'id':ann.id}

@app.patch('/api/announcements/{aid}')
def update_announcement(aid:str,p:AnnouncementIn,db=Depends(dbdep),u=Depends(auth)):
 roles(u,'admin','superadmin')
 ann=db.get(Announcement,aid)
 if not ann:raise HTTPException(404,'公告不存在')
 if u.role=='admin':
  ac=user_campuses(u)
  if ann.campus not in ac and ann.author not in (u.name,u.username):
   raise HTTPException(403,'無權編輯此公告')
 title=clean_text(p.title)
 content=(p.content or '').strip()
 if not title or not content:
  raise HTTPException(400,'請填寫公告標題與內容')
 target,aud=validate_announcement_scope(u,p.campus,p.audience)
 ann.title=title[:120]
 ann.content=content[:3000]
 ann.campus=target
 ann.audience=aud
 ann.pinned=bool(p.pinned)
 log(db,u,'update_announcement',detail=f'{target}/{aud}: {title[:30]}')
 db.commit()
 return {'ok':True}

@app.patch('/api/announcements/{aid}/pin')
def toggle_pin_announcement(aid:str,db=Depends(dbdep),u=Depends(auth)):
 roles(u,'admin','superadmin')
 ann=db.get(Announcement,aid)
 if not ann:raise HTTPException(404,'公告不存在')
 if u.role=='admin':
  ac=user_campuses(u)
  if ann.campus not in ac and ann.author not in (u.name,u.username):
   raise HTTPException(403,'無權置頂此公告')
 ann.pinned=not bool(ann.pinned)
 log(db,u,'pin_announcement',detail=f'{ann.title[:30]} -> pinned={ann.pinned}')
 db.commit()
 return {'ok':True,'pinned':ann.pinned}

@app.delete('/api/announcements/{aid}')
def delete_announcement(aid:str,db=Depends(dbdep),u=Depends(auth)):
 roles(u,'admin','superadmin')
 ann=db.get(Announcement,aid)
 if not ann:raise HTTPException(404,'公告不存在')
 if u.role=='admin':
  ac=user_campuses(u)
  if ann.campus not in ac and ann.author not in (u.name,u.username):
   raise HTTPException(403,'無權刪除此公告')
 log(db,u,'delete_announcement',detail=ann.title[:30])
 db.delete(ann);db.commit();return {'ok':True}
# =====================================================================

@app.get('/api/students')
def students(db=Depends(dbdep),u=Depends(auth)):
 if u.role=='parent':
  return [public(db,s,viewer=u) for s in parent_students(db,u)]
 q=select(Student)
 if u.role=='admin':q=q.where(Student.campus.in_(user_campuses(u)))
 st_list=db.scalars(q).all()
 st_list.sort(key=lambda s:(student_number_sort_key(s.number),s.campus or '',s.name or ''))
 parent_users=db.scalars(select(User).where(User.role=='parent')).all()
 by_phone={normalize_phone(x.username) or clean_text(x.username):x for x in parent_users if x.username}
 by_sid={x.student_id:x for x in parent_users if x.student_id}
 res=[]
 for s in st_list:
  ph_key=normalize_phone(s.parentPhone) or clean_text(s.parentPhone)
  acc=by_phone.get(ph_key) or by_sid.get(s.id)
  res.append(public(db,s,viewer=u,parent_acc=acc))
 return res

class StudentIn(BaseModel):
 name:str
 number:str=''
 campus:str='仁德學院'
 parentName:str=''
 parentPhone:str
 password:str=''
 studentType:str='新生'
 planType:str='A'
 purchaseDate:str
 legacyClasses:int|None=None
 remainingLeaves:int|None=None
 equipment:dict|None=None

@app.post('/api/students')
def addstudent(p:StudentIn,db=Depends(dbdep),u=Depends(auth)):
 roles(u,'admin','superadmin')
 check_campus_access(u,p.campus)
 phone=normalize_phone(p.parentPhone)
 if not clean_text(p.name) or not re.fullmatch(r'09\d{8}',phone):raise HTTPException(400,'請填寫學員姓名與正確家長手機（09 開頭 10 碼）')
 if p.planType not in ('A','B'):raise HTTPException(400,'方案錯誤')
 existing_user=db.scalars(select(User).where(User.username==phone)).first()
 if existing_user and existing_user.role!='parent':
  raise HTTPException(409,'此手機號碼已被系統管理員帳號使用')
 raw_pwd=(p.password or '').strip()
 if raw_pwd:
  pwcheck(raw_pwd)
 try:
  purchase_dt=parse_iso_date(p.purchaseDate)
 except (ValueError,TypeError):
  raise HTTPException(400,'日期格式錯誤，請使用 YYYY-MM-DD')
 c,l,m=(11,4,4) if p.planType=='A' else (12,8,6)
 if p.studentType=='舊生':
  if p.legacyClasses is None or p.legacyClasses<0:
   raise HTTPException(400,'舊生請填寫原本剩餘堂數（0 以上的整數）')
  leg=int(p.legacyClasses)
  tot_c=leg
  rem_c=leg
  exp_dt=NO_EXPIRY_LABEL
  rem_l=l if p.remainingLeaves is None else int(p.remainingLeaves)
  if rem_l<0:raise HTTPException(400,'剩餘請假不可為負數')
  tot_l=max(l,rem_l)
 else:
  leg=0
  tot_c=c
  rem_c=c
  exp_dt=month(purchase_dt,m)
  tot_l=l
  rem_l=l
 s=Student(name=clean_text(p.name),number=clean_text(p.number),campus=p.campus,parentName=clean_text(p.parentName),parentPhone=phone,studentType=p.studentType,planType=p.planType,purchaseDate=purchase_dt,expiryDate=exp_dt,totalClasses=tot_c,remainingClasses=rem_c,legacyClasses=leg,totalLeaves=tot_l,remainingLeaves=rem_l,equipment={k:{'size':clean_text((p.equipment or {}).get(k,{}).get('size',''))[:30],'issued':False,'date':''} for k in eqdefault()})
 db.add(s);db.flush()
 if not existing_user:
  init_pwd=raw_pwd or DEFAULT_PARENT_PASSWORD
  init_hash=ph.hash(raw_pwd) if raw_pwd else DEFAULT_PARENT_HASH
  db.add(User(username=phone,name=clean_text(p.parentName) or clean_text(p.name),role='parent',active=True,password_hash=init_hash,password_plain=init_pwd,student_id=s.id))
 else:
  if raw_pwd:
   existing_user.password_hash=ph.hash(raw_pwd)
   existing_user.password_plain=raw_pwd
  elif not existing_user.password_plain:
   existing_user.password_hash=DEFAULT_PARENT_HASH
   existing_user.password_plain=DEFAULT_PARENT_PASSWORD
  if not existing_user.student_id:
   existing_user.student_id=s.id
  if clean_text(p.parentName) and not existing_user.name:
   existing_user.name=clean_text(p.parentName)
 log(db,u,'add_student',s.id,f'parent_grouped={bool(existing_user)}');db.commit();return {'id':s.id,'grouped':bool(existing_user)}

class StudentEditIn(BaseModel):
 name:str
 number:str=''
 campus:str
 parentName:str=''
 parentPhone:str
 studentType:str='新生'
 planType:str='A'
 purchaseDate:str
 expiryDate:str=''

@app.patch('/api/students/{sid}')
def edit_student(sid:str,p:StudentEditIn,db=Depends(dbdep),u=Depends(auth)):
 roles(u,'admin','superadmin')
 st=student(db,sid,lock=True,u=u)
 new_name=clean_text(p.name)
 new_phone=normalize_phone(p.parentPhone)
 new_campus=clean_text(p.campus)
 new_number=clean_text(p.number)
 new_parent_name=clean_text(p.parentName)
 new_stype=clean_text(p.studentType)
 new_plan=clean_text(p.planType)
 if not new_name:raise HTTPException(400,'請填寫學員姓名')
 if not re.fullmatch(r'09\d{8}',new_phone):raise HTTPException(400,'請填寫正確家長手機（09 開頭 10 碼）')
 if new_campus not in ALL_CAMPUSES:raise HTTPException(400,'分館選擇錯誤')
 check_campus_access(u,new_campus)
 if new_stype not in ('新生','舊生'):raise HTTPException(400,'新舊生選項錯誤')
 if new_plan not in ('A','B'):raise HTTPException(400,'方案選項錯誤')
 try:
  new_purchase_dt=parse_iso_date(p.purchaseDate)
 except (ValueError,TypeError):
  raise HTTPException(400,'購買生效日期格式錯誤，請使用 YYYY-MM-DD')
 raw_exp=clean_text(p.expiryDate)
 if not raw_exp or raw_exp==NO_EXPIRY_LABEL:
  new_exp_dt=NO_EXPIRY_LABEL
 else:
  try:
   new_exp_dt=parse_iso_date(raw_exp)
  except (ValueError,TypeError):
   raise HTTPException(400,'到期日格式錯誤（請填寫 YYYY-MM-DD 或留空代表不限期）')

 dup_st=db.scalars(select(Student).where(Student.parentPhone==new_phone,Student.name==new_name,Student.id!=sid)).first()
 if dup_st:
  raise HTTPException(409,f'手機號碼 {new_phone} 下已存在名為「{new_name}」的學員')

 old_phone=normalize_phone(st.parentPhone) or clean_text(st.parentPhone)
 if new_phone!=old_phone:
  target_user=db.scalars(select(User).where(User.username==new_phone)).first()
  if target_user and target_user.role!='parent':
   raise HTTPException(409,'此新手機號碼已被系統管理員帳號使用')

  old_siblings=db.scalars(select(Student).where(Student.parentPhone==old_phone,Student.id!=sid)).all() if old_phone else []
  old_user=db.scalars(select(User).where(User.username==old_phone,User.role=='parent')).first() if old_phone else None

  if target_user:
   if not target_user.student_id:
    target_user.student_id=st.id
   if new_parent_name and not target_user.name:
    target_user.name=new_parent_name
   if old_user and old_user.id!=target_user.id:
    if old_siblings:
     if old_user.student_id==st.id:
      old_user.student_id=old_siblings[0].id
    else:
     for sess in db.scalars(select(SessionToken).where(SessionToken.user_id==old_user.id)).all():
      db.delete(sess)
     db.delete(old_user)
  else:
   if old_user and not old_siblings:
    old_user.username=new_phone
    if new_parent_name:
     old_user.name=new_parent_name
    for sess in db.scalars(select(SessionToken).where(SessionToken.user_id==old_user.id)).all():
     db.delete(sess)
   else:
    if old_user and old_siblings and old_user.student_id==st.id:
     old_user.student_id=old_siblings[0].id
    db.add(User(
     username=new_phone,
     name=new_parent_name or new_name,
     password_hash=DEFAULT_PARENT_HASH,
     password_plain=DEFAULT_PARENT_PASSWORD,
     role='parent',
     active=False,
     student_id=st.id
    ))
 else:
  cur_user=db.scalars(select(User).where(User.username==new_phone,User.role=='parent')).first()
  if cur_user and new_parent_name:
   cur_user.name=new_parent_name

 changes=[]
 if st.name!=new_name:changes.append(f'姓名:{st.name}->{new_name}')
 if (st.number or '')!=new_number:changes.append(f'背號:{st.number}->{new_number}')
 if st.campus!=new_campus:changes.append(f'分館:{st.campus}->{new_campus}')
 if (st.parentName or '')!=new_parent_name:changes.append(f'家長:{st.parentName}->{new_parent_name}')
 if old_phone!=new_phone:changes.append(f'電話:{old_phone}->{new_phone}')
 if st.studentType!=new_stype:changes.append(f'新舊生:{st.studentType}->{new_stype}')
 if st.planType!=new_plan:changes.append(f'方案:{st.planType}->{new_plan}')
 if st.purchaseDate!=new_purchase_dt:changes.append(f'生效日:{st.purchaseDate}->{new_purchase_dt}')
 if st.expiryDate!=new_exp_dt:changes.append(f'到期日:{st.expiryDate}->{new_exp_dt}')

 st.name=new_name
 st.number=new_number
 st.campus=new_campus
 st.parentName=new_parent_name
 st.parentPhone=new_phone
 st.studentType=new_stype
 st.planType=new_plan
 st.purchaseDate=new_purchase_dt
 st.expiryDate=new_exp_dt

 log(db,u,'edit_student',st.id,';'.join(changes) if changes else 'no_change')
 db.commit()
 return {'ok':True}

@app.get('/api/students/{sid}/account')
def student_account(sid:str,db=Depends(dbdep),u=Depends(auth)):
 roles(u,'admin','superadmin')
 st=student(db,sid,u=u)
 account=find_parent_account(db,st)
 return {'username':account.username if account else st.parentPhone,'active':bool(account and account.active),'hasAccount':bool(account),'password':(account.password_plain if account and u.role=='superadmin' else '')}

class ResetStudentPassword(BaseModel):newPassword:str
@app.post('/api/students/{sid}/reset-password')
def reset_student_password(sid:str,p:ResetStudentPassword,db=Depends(dbdep),u=Depends(auth)):
 roles(u,'superadmin');pwcheck(p.newPassword)
 st=student(db,sid,True)
 phone=normalize_phone(st.parentPhone) or clean_text(st.parentPhone)
 account=find_parent_account(db,st)
 if not account:
  if not phone:raise HTTPException(400,'此學員缺少家長手機號碼')
  account=User(username=phone,name=st.parentName or st.name,password_hash=ph.hash(p.newPassword),password_plain=p.newPassword,role='parent',active=True,student_id=st.id)
  db.add(account)
 else:
  account.password_hash=ph.hash(p.newPassword)
  account.password_plain=p.newPassword
  for sess in db.scalars(select(SessionToken).where(SessionToken.user_id==account.id)).all():db.delete(sess)
 log(db,u,'reset_parent_password',sid)
 db.commit();return {'ok':True}

@app.delete('/api/students/{sid}')
def delete_student(sid:str,db=Depends(dbdep),u=Depends(auth)):
 roles(u,'superadmin')
 st=student(db,sid,True)
 phone=normalize_phone(st.parentPhone) or clean_text(st.parentPhone)
 siblings=db.scalars(select(Student).where(Student.parentPhone==phone,Student.id!=sid)).all() if phone else []
 if siblings:
  account=find_parent_account(db,st)
  if account and account.student_id==sid:
   account.student_id=siblings[0].id
 else:
  accounts=db.scalars(select(User).where((User.student_id==sid) | ((User.username==phone) & (User.role=='parent')))).all() if phone else db.scalars(select(User).where(User.student_id==sid)).all()
  for account in accounts:
   for sess in db.scalars(select(SessionToken).where(SessionToken.user_id==account.id)).all():db.delete(sess)
   db.delete(account)
 for model in (Attendance,Renewal,CourseBooking):
  for record in db.scalars(select(model).where(model.student_id==sid)).all():db.delete(record)
 log(db,u,'delete_student',sid,st.name)
 db.delete(st);db.commit();return {'ok':True}

class AttendanceIn(BaseModel):
 date:str
 status:str
 note:str=''
 sessionType:str='常態課程'

@app.post('/api/students/{sid}/attendance')
def attendance(sid:str,p:AttendanceIn,db=Depends(dbdep),u=Depends(auth)):
 roles(u,'admin','superadmin')
 if p.status not in ('present','leave','absent'):raise HTTPException(400,'狀態錯誤')
 att_type=normalize_attendance_type(p.sessionType)
 s=student(db,sid,True,u=u)
 if db.scalars(select(Attendance).where(Attendance.student_id==sid,Attendance.date==p.date,Attendance.sessionType==att_type)).first():
  raise HTTPException(409,f'當日「{att_type}」已點名')
 deducted_from='plan'
 if p.status=='leave':
  if int(s.remainingLeaves or 0)<1:raise HTTPException(409,'剩餘請假額度不足')
  s.remainingLeaves=int(s.remainingLeaves)-1
  deducted_from='leave'
 else:
  if int(s.remainingClasses or 0)<1:raise HTTPException(409,'剩餘堂數不足')
  leg=int(s.legacyClasses or 0)
  if leg>0:
   s.legacyClasses=leg-1
   deducted_from='legacy'
  else:
   deducted_from='plan'
  s.remainingClasses=int(s.remainingClasses)-1
 db.add(Attendance(student_id=sid,date=p.date,campus=s.campus,sessionType=att_type,status=p.status,note=p.note,deductedFrom=deducted_from))
 log(db,u,'attendance',sid,f'{att_type}:{p.status}:{deducted_from}')
 db.commit();return {'ok':True}

@app.delete('/api/students/{sid}/attendance/{day}')
def cancel(sid:str,day:str,sessionType:str='常態課程',db=Depends(dbdep),u=Depends(auth)):
 roles(u,'admin','superadmin')
 att_type=normalize_attendance_type(sessionType)
 s=student(db,sid,True,u=u)
 a=db.scalars(select(Attendance).where(Attendance.student_id==sid,Attendance.date==day,Attendance.sessionType==att_type)).first()
 if not a:raise HTTPException(404,'找不到紀錄')
 if a.status=='leave':
  s.remainingLeaves=int(s.remainingLeaves or 0)+1
 else:
  s.remainingClasses=int(s.remainingClasses or 0)+1
  if (a.deductedFrom or 'plan')=='legacy':
   s.legacyClasses=int(s.legacyClasses or 0)+1
 db.delete(a);log(db,u,'cancel_attendance',sid,f'{day}:{att_type}');db.commit();return {'ok':True}

class NoteIn(BaseModel):
 note:str
 sessionType:str='常態課程'

@app.patch('/api/students/{sid}/attendance/{day}')
def note(sid:str,day:str,p:NoteIn,db=Depends(dbdep),u=Depends(auth)):
 roles(u,'admin','superadmin')
 att_type=normalize_attendance_type(p.sessionType)
 student(db,sid,u=u)
 a=db.scalars(select(Attendance).where(Attendance.student_id==sid,Attendance.date==day,Attendance.sessionType==att_type)).first()
 if not a:raise HTTPException(404,'請先點名')
 a.note=p.note;log(db,u,'note',sid,f'{day}:{att_type}');db.commit();return {'ok':True}

class EquipmentIn(BaseModel):equipment:dict
@app.put('/api/students/{sid}/equipment')
def equipment(sid:str,p:EquipmentIn,db=Depends(dbdep),u=Depends(auth)):
 roles(u,'admin','superadmin');s=student(db,sid,True,u=u);s.equipment={k:{'size':clean_text(p.equipment.get(k,{}).get('size','')),'issued':bool(p.equipment.get(k,{}).get('issued',False)),'date':clean_text(p.equipment.get(k,{}).get('date',''))} for k in eqdefault()};log(db,u,'equipment',sid);db.commit();return {'ok':True}

class Balance(BaseModel):remainingClasses:int;legacyClasses:int|None=None;remainingLeaves:int;reason:str=''
@app.patch('/api/students/{sid}/balance')
def balance(sid:str,p:Balance,db=Depends(dbdep),u=Depends(auth)):
 roles(u,'superadmin')
 if min(p.remainingClasses,p.remainingLeaves)<0:raise HTTPException(400,'不可為負數')
 s=student(db,sid,True)
 leg=int(s.legacyClasses or 0) if p.legacyClasses is None else int(p.legacyClasses)
 if leg<0:raise HTTPException(400,'原本剩餘堂數不可為負數')
 if leg>p.remainingClasses:raise HTTPException(400,'原本剩餘堂數不可大於總剩餘堂數')
 s.remainingClasses=p.remainingClasses
 s.legacyClasses=leg
 s.remainingLeaves=p.remainingLeaves
 log(db,u,'adjust_balance',sid,p.reason);db.commit();return {'ok':True}

class RenewalIn(BaseModel):planType:str;bankLast5:str
@app.post('/api/students/{sid}/renewals')
def renewal(sid:str,p:RenewalIn,db=Depends(dbdep),u=Depends(auth)):
 own(db,u,sid)
 if p.planType not in ('A','B') or not re.fullmatch('[0-9]{5}',p.bankLast5):raise HTTPException(400,'輸入不正確')
 s=student(db,sid,True)
 if db.scalars(select(Renewal).where(Renewal.student_id==sid,Renewal.status=='pending')).first():raise HTTPException(409,'已有待審核續約')
 months=4 if p.planType=='A' else 6
 base_dt=s.expiryDate if is_valid_iso_date(s.expiryDate) else tw_today()
 db.add(Renewal(student_id=sid,planType=p.planType,bankLast5=p.bankLast5,requestTime=now().isoformat(),status='pending',confirmTime='',prevExpiryDate=s.expiryDate,newExpiryDate=month(base_dt,months)))
 log(db,u,'renewal_request',sid);db.commit();return {'ok':True}

@app.post('/api/renewals/{rid}/approve')
def approve(rid:str,db=Depends(dbdep),u=Depends(auth)):
 roles(u,'superadmin');r=db.scalars(select(Renewal).where(Renewal.id==rid).with_for_update()).first()
 if not r or r.status!='pending':raise HTTPException(409,'無待審核資料')
 s=student(db,r.student_id,True);c,l,m=(11,4,4) if r.planType=='A' else (12,8,6)
 r.prevExpiryDate=s.expiryDate
 base_dt=s.expiryDate if is_valid_iso_date(s.expiryDate) else tw_today()
 r.newExpiryDate=month(base_dt,m)
 s.expiryDate=r.newExpiryDate
 s.planType=r.planType
 s.totalClasses=int(s.totalClasses or 0)+c
 s.remainingClasses=int(s.remainingClasses or 0)+c
 s.totalLeaves=int(s.totalLeaves or 0)+l
 s.remainingLeaves=int(s.remainingLeaves or 0)+l
 r.status='approved';r.confirmTime=now().isoformat()
 log(db,u,'approve_renewal',s.id);db.commit();return {'ok':True}

class PasswordIn(BaseModel):oldPassword:str;newPassword:str
@app.post('/api/password')
def password(p:PasswordIn,db=Depends(dbdep),u=Depends(auth)):
 pwcheck(p.newPassword)
 try:ph.verify(u.password_hash,p.oldPassword)
 except VerificationError:raise HTTPException(400,'舊密碼錯誤')
 u.password_hash=ph.hash(p.newPassword)
 if u.role in ('admin','parent'):u.password_plain=p.newPassword
 log(db,u,'change_password');db.commit();return {'ok':True}

class AdminIn(BaseModel):username:str;name:str;password:str;campuses:list[str]=list(ALL_CAMPUSES)
@app.get('/api/admins')
def admins(db=Depends(dbdep),u=Depends(auth)):
 roles(u,'superadmin')
 return [{'id':x.id,'username':x.username,'name':x.name,'password':x.password_plain or '','campuses':normalize_campuses(x.campuses),'active':bool(x.active)} for x in db.scalars(select(User).where(User.role=='admin'))]

@app.post('/api/admins')
def addadmin(p:AdminIn,db=Depends(dbdep),u=Depends(auth)):
 roles(u,'superadmin');pwcheck(p.password)
 uname=clean_text(p.username)
 if not uname or not clean_text(p.name):raise HTTPException(400,'請填寫管理員帳號與姓名')
 valid_campuses=[c for c in ALL_CAMPUSES if c in (p.campuses or [])]
 if not valid_campuses:raise HTTPException(400,'請至少勾選一個可管理的學院')
 if db.scalars(select(User).where(User.username==uname)).first():raise HTTPException(409,'帳號已存在')
 db.add(User(username=uname,name=clean_text(p.name),role='admin',password_hash=ph.hash(p.password),password_plain=p.password,campuses=valid_campuses,active=True))
 log(db,u,'add_admin',detail=f'{uname} ({",".join(valid_campuses)})');db.commit();return {'ok':True}

class AdminUpdate(BaseModel):campuses:list[str]|None=None;newPassword:str|None=None
@app.patch('/api/admins/{aid}')
def update_admin(aid:str,p:AdminUpdate,db=Depends(dbdep),u=Depends(auth)):
 roles(u,'superadmin');a=db.scalars(select(User).where(User.id==aid,User.role=='admin')).first()
 if not a:raise HTTPException(404,'帳號不存在')
 details=[]
 if p.campuses is not None:
  valid_campuses=[c for c in ALL_CAMPUSES if c in p.campuses]
  if not valid_campuses:raise HTTPException(400,'請至少勾選一個可管理的學院')
  a.campuses=valid_campuses
  details.append('campuses='+','.join(valid_campuses))
 if p.newPassword is not None and p.newPassword!='':
  pwcheck(p.newPassword)
  a.password_hash=ph.hash(p.newPassword)
  a.password_plain=p.newPassword
  for sess in db.scalars(select(SessionToken).where(SessionToken.user_id==a.id)).all():db.delete(sess)
  details.append('reset_password')
 log(db,u,'update_admin',detail=f'{a.username}: {";".join(details)}');db.commit();return {'ok':True}

@app.patch('/api/admins/{aid}/toggle')
def toggle(aid:str,db=Depends(dbdep),u=Depends(auth)):
 roles(u,'superadmin');a=db.scalars(select(User).where(User.id==aid,User.role=='admin')).first()
 if not a:raise HTTPException(404,'帳號不存在')
 a.active=not bool(a.active)
 if not a.active:
  for sess in db.scalars(select(SessionToken).where(SessionToken.user_id==a.id)).all():db.delete(sess)
 log(db,u,'toggle_admin',detail=f'{a.username} -> active={a.active}');db.commit();return {'ok':True,'active':a.active}

@app.delete('/api/admins/{aid}')
def delete_admin(aid:str,db=Depends(dbdep),u=Depends(auth)):
 roles(u,'superadmin');a=db.scalars(select(User).where(User.id==aid,User.role=='admin')).first()
 if not a:raise HTTPException(404,'帳號不存在')
 for sess in db.scalars(select(SessionToken).where(SessionToken.user_id==a.id)).all():db.delete(sess)
 log(db,u,'delete_admin',detail=f'{a.username} ({a.name})')
 db.delete(a);db.commit();return {'ok':True}

@app.get('/api/export.xlsx')
def export(db=Depends(dbdep),u=Depends(auth)):
 roles(u,'admin','superadmin')
 allowed_campuses=user_campuses(u)
 from openpyxl import Workbook
 w=Workbook();w.remove(w.active)
 allowed_sids={s.id for s in db.scalars(select(Student).where(Student.campus.in_(allowed_campuses)))}
 for name,model,fields in [('學員名冊',Student,['id','name','number','campus','parentName','parentPhone','studentType','planType','purchaseDate','expiryDate','totalClasses','remainingClasses','legacyClasses','totalLeaves','remainingLeaves']),('點名紀錄',Attendance,['student_id','date','campus','sessionType','status','deductedFrom','note']),('續約紀錄',Renewal,['student_id','planType','bankLast5','requestTime','status','confirmTime','prevExpiryDate','newExpiryDate'])]:
  sh=w.create_sheet(name);sh.append(fields)
  if name=='學員名冊':
   sh.column_dimensions['F'].number_format='@'
   sh.column_dimensions['F'].width=16
  rows_list=list(db.scalars(select(model)))
  if name=='學員名冊':
   rows_list=[x for x in rows_list if x.campus in allowed_campuses]
   rows_list.sort(key=lambda s:(s.campus or '',student_number_sort_key(s.number),s.name or ''))
  idx=2
  for x in rows_list:
   if name!='學員名冊' and x.student_id not in allowed_sids:continue
   row_vals=[getattr(x,k) for k in fields]
   if name=='學員名冊':
    phone_val=normalize_phone(x.parentPhone) or clean_text(x.parentPhone)
    row_vals[5]=str(phone_val)
   sh.append(row_vals)
   if name=='學員名冊':
    cell=sh.cell(row=idx,column=6)
    cell.value=str(row_vals[5])
    cell.number_format='@'
   idx+=1
 sh=w.create_sheet('裝備領用');sh.append(['學員ID','項目','尺寸','已領取','日期'])
 eq_students=list(db.scalars(select(Student).where(Student.campus.in_(allowed_campuses))))
 eq_students.sort(key=lambda s:(s.campus or '',student_number_sort_key(s.number),s.name or ''))
 for s in eq_students:
  for k,v in (s.equipment or {}).items():sh.append([s.id,k,v.get('size',''),v.get('issued',False),v.get('date','')])
 b=io.BytesIO();w.save(b);b.seek(0);return StreamingResponse(b,media_type='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',headers={'Content-Disposition':'attachment; filename="magic_baseball.xlsx"'})

REQUIRED_IMPORT_HEADERS = ['學員姓名','背號','場域','家長姓名','家長電話','新舊生','方案','購買生效日','制服尺寸','球褲尺寸','練習衣尺寸']
TEMPLATE_IMPORT_HEADERS = ['學員姓名','背號','場域','家長姓名','家長電話','新舊生','方案','購買生效日','原本剩餘堂數','制服尺寸','球褲尺寸','練習衣尺寸']

@app.get('/api/students/import-template.xlsx')
def import_template(u=Depends(auth)):
 roles(u,'admin','superadmin')
 from openpyxl import Workbook
 w=Workbook();sh=w.active;sh.title='學員匯入';sh.append(TEMPLATE_IMPORT_HEADERS)
 sh.append(['測試新生',15,'仁德學院','測試家長A','0900000001','新生','A','2026-11-02','',140,140,'M'])
 sh.append(['測試舊生',28,'南英學院','測試家長B','0900000002','舊生','B','2026-11-02',7,150,150,'L'])
 sh.column_dimensions['E'].number_format='@'
 for r in range(1,1001):
  cell=sh.cell(row=r,column=5)
  cell.number_format='@'
  if r>=2 and cell.value is not None:
   cell.value=str(cell.value)
 sh.freeze_panes='A2'
 for col in sh.columns:
  sh.column_dimensions[col[0].column_letter].width=18
 sh2=w.create_sheet('使用說明')
 sh2.append(['僅上傳 .xlsx；第一列欄名請勿修改。範例第 2、3 列請刪除後再匯入。'])
 sh2.append(['新舊生為「新生」時：原本剩餘堂數請留空，系統自動依購買生效日與方案計算堂數與到期日。'])
 sh2.append(['新舊生為「舊生」時：請填入「原本剩餘堂數」（數字），舊生原本堂數不計算到期日；後續新購方案時才開始計算到期日，且上課優先扣除原本剩餘堂數。'])
 sh2.append(['家長電話：整欄已設定為純文字格式（@），直接輸入 0912345678 即可保留開頭的 0。'])
 sh2.append(['同家長多位學員：若同一位家長有多位小朋友，家長電話填寫相同號碼即可，系統會自動歸納在同一個家長帳號下。'])
 sh2.append(['重複匯入更新：若系統內已存在相同「家長手機＋學員姓名」的學員，匯入時會自動覆寫更新該學員資料（並保留原本已領取的裝備紀錄）。'])
 sh2.append([f'家長帳號預設密碼：統一預設為 {DEFAULT_PARENT_PASSWORD}（帳號為家長手機號碼），新建帳號預設停用，可由超級管理員一鍵啟用。'])
 sh2.append(['方案 A：11 堂/4 個月/4 次請假；方案 B：12 堂/6 個月/8 次請假。'])
 b=io.BytesIO();w.save(b);b.seek(0)
 return StreamingResponse(b,media_type='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',headers={'Content-Disposition':'attachment; filename="magic_students_import_template.xlsx"'})

@app.post('/api/students/import.xlsx')
async def import_students_excel(request:Request,db=Depends(dbdep),u=Depends(auth)):
 roles(u,'admin','superadmin')
 allowed_campuses=user_campuses(u)
 from openpyxl import load_workbook

 content_type=(request.headers.get('content-type') or '').lower()
 raw=b''
 if 'multipart/form-data' in content_type:
  form=await request.form()
  upload=form.get('file')
  if upload is None or not hasattr(upload,'read'):
   raise HTTPException(400,'未收到上傳的 Excel 檔案（欄位名稱需為 file）')
  raw=await upload.read()
 else:
  raw=await request.body()

 if not raw:
  raise HTTPException(400,'上傳的檔案內容為空，請重新選擇 .xlsx 檔案後再試')
 if len(raw)>3_000_000:
  raise HTTPException(413,'檔案大小超過 3 MB 限制，請分批匯入')
 if not raw.startswith(b'PK'):
  raise HTTPException(400,'檔案格式不符：請上傳標準 .xlsx 格式的 Excel 檔案（不支援舊版 .xls 或 .csv）')

 try:
  w=load_workbook(io.BytesIO(raw),read_only=False,data_only=True)
  sh=w['學員匯入'] if '學員匯入' in w.sheetnames else w.active
  rows=sh.iter_rows(values_only=True)
  first_row=next(rows,None)
  if not first_row:raise HTTPException(400,'Excel 工作表為空，請確認第一列是否包含欄位標題')
  header=[clean_text(v) for v in first_row]
  missing=[h for h in REQUIRED_IMPORT_HEADERS if h not in header]
  if missing:raise HTTPException(400,f'缺少必要欄位：【{"、".join(missing)}】。請勿修改第一列標題名稱，或重新下載匯入範本。')
  idx={h:header.index(h) for h in header if h}
  prepared=[];errors=[];seen_student_keys=set()
  for excel_row,values in enumerate(rows,2):
   if excel_row>502:raise HTTPException(400,'單次匯入上限為 500 筆資料，請拆分成多個檔案後再試')
   if not any(v is not None and clean_text(v) for v in values):continue
   def raw_val(k):
    if k not in idx:return None
    i=idx[k]
    return values[i] if i<len(values) else None
   def val(k):
    return clean_text(raw_val(k))
   row_errs=[]
   name=val('學員姓名')
   raw_phone=val('家長電話')
   phone=normalize_phone(raw_val('家長電話'))
   raw_campus=val('場域')
   campus=normalize_campus_alias(raw_campus)
   raw_stype=val('新舊生')
   stype=normalize_student_type(raw_stype)
   raw_plan=val('方案')
   plan=normalize_plan_alias(raw_plan)
   start_raw=raw_val('購買生效日')

   if not name:
    row_errs.append('【學員姓名】不可為空')
   if not raw_phone:
    row_errs.append('【家長電話】不可為空')
   elif not re.fullmatch(r'09\d{8}',phone):
    row_errs.append(f'【家長電話】格式錯誤（目前內容："{raw_phone}" → 需為 09 開頭的 10 碼手機號碼）')
   if campus not in ALL_CAMPUSES:
    row_errs.append(f'【場域】錯誤（目前內容："{raw_campus}" → 僅允許填寫「{"」或「".join(ALL_CAMPUSES)}」）')
   elif campus not in allowed_campuses:
    row_errs.append(f'【場域】權限不足（您無權匯入「{campus}」的學員）')
   if plan not in ('A','B'):
    row_errs.append(f'【方案】錯誤（目前內容："{raw_plan}" → 請填寫「A」或「B」）')
   if stype not in ('新生','舊生'):
    row_errs.append(f'【新舊生】錯誤（目前內容："{raw_stype}" → 請填寫「新生」或「舊生」）')
   start=''
   try:
    start=parse_iso_date(start_raw)
   except (ValueError,TypeError):
    row_errs.append(f'【購買生效日】格式錯誤（目前內容："{clean_text(start_raw)}" → 請填寫如 2026-11-02 或 2026/11/02）')

   leg=0
   if stype=='舊生':
    raw_leg=val('原本剩餘堂數') or val('原本堂數')
    if raw_leg=='':
     leg=0
    else:
     try:
      leg=int(float(raw_leg))
      if leg<0:raise ValueError()
     except ValueError:
      row_errs.append(f'【原本剩餘堂數】錯誤（目前內容："{raw_leg}" → 舊生須填寫 0 以上的整數）')

   if name and phone:
    stu_key=(phone,name)
    if stu_key in seen_student_keys:
     row_errs.append(f'【檔案內重複】此 Excel 內已有相同家長電話（{phone}）與學員姓名（{name}）')
    else:
     seen_student_keys.add(stu_key)

   if row_errs:
    errors.append(f'第 {excel_row} 列：'+'、'.join(row_errs))
    continue

   c,l,m=(11,4,4) if plan=='A' else (12,8,6)
   if stype=='舊生':
    tot_c=leg
    rem_c=leg
    exp_dt=NO_EXPIRY_LABEL
   else:
    tot_c=c
    rem_c=c
    exp_dt=month(start,m)

   prepared.append(dict(
    name=name,
    number=val('背號'),
    campus=campus,
    parentName=val('家長姓名'),
    parentPhone=phone,
    studentType=stype,
    planType=plan,
    purchaseDate=start,
    expiryDate=exp_dt,
    totalClasses=tot_c,
    remainingClasses=rem_c,
    legacyClasses=leg,
    totalLeaves=l,
    remainingLeaves=l,
    jersey=val('制服尺寸'),
    pants=val('球褲尺寸'),
    practiceShirt=val('練習衣尺寸')
   ))
  w.close()
 except HTTPException:raise
 except Exception as ex:
  raise HTTPException(400,f'無法解析 Excel 檔案（{type(ex).__name__}: {str(ex)}），請確認檔案未加密並另存為 .xlsx 後重試')

 if not prepared and not errors:raise HTTPException(400,'Excel 檔案中沒有找到任何學員資料列（請確認資料是否填寫在第 2 列之後）')
 if errors:
  preview='\n'.join(errors[:20])
  more=f'\n……（共 {len(errors)} 列發生錯誤，請修正後重新整批匯入）' if len(errors)>20 else ''
  raise HTTPException(400,f'發現以下格式問題（本次未匯入任何資料）：\n{preview}{more}')

 try:
  db_errors=[]
  existing_students_map:dict[tuple[str,str],Student]={}
  for item in prepared:
   existing_u=db.scalars(select(User).where(User.username==item['parentPhone'])).first()
   if existing_u and existing_u.role!='parent':
    db_errors.append(f"學員「{item['name']}」：家長手機 {item['parentPhone']} 已被系統管理員帳號占用")
   existing_st=db.scalars(select(Student).where(Student.parentPhone==item['parentPhone'],Student.name==item['name']).with_for_update()).first()
   if existing_st:
    if u.role=='admin' and existing_st.campus not in allowed_campuses:
     db_errors.append(f"學員「{item['name']}」：該學員原屬「{existing_st.campus}」，您無權覆寫更新其資料")
    else:
     existing_students_map[(item['parentPhone'],item['name'])]=existing_st

  if db_errors:
   preview='\n'.join(db_errors[:20])
   more=f'\n……（共 {len(db_errors)} 筆衝突）' if len(db_errors)>20 else ''
   raise HTTPException(409,f'資料庫權限或帳號衝突（本次未匯入任何資料）：\n{preview}{more}')

  user_cache:dict[str,User]={}
  new_student_count=0
  updated_student_count=0
  new_parent_count=0
  grouped_count=0

  for item in prepared:
   phone=item['parentPhone']
   stu_key=(phone,item['name'])
   existing_st=existing_students_map.get(stu_key)
   valid_parent_name=item['parentName'] if item['parentName'] and item['parentName']!='未知' else ''

   if existing_st:
    cur_eq={**eqdefault(),**(existing_st.equipment or {})}
    for k in ('jersey','pants','practiceShirt'):
     if item[k]:
      cur_eq[k]['size']=item[k]
    existing_st.number=item['number']
    existing_st.campus=item['campus']
    if valid_parent_name:
     existing_st.parentName=valid_parent_name
    elif not existing_st.parentName and item['parentName']:
     existing_st.parentName=item['parentName']
    existing_st.studentType=item['studentType']
    existing_st.planType=item['planType']
    existing_st.purchaseDate=item['purchaseDate']
    existing_st.expiryDate=item['expiryDate']
    existing_st.totalClasses=item['totalClasses']
    existing_st.remainingClasses=item['remainingClasses']
    existing_st.legacyClasses=item['legacyClasses']
    existing_st.totalLeaves=item['totalLeaves']
    existing_st.remainingLeaves=item['remainingLeaves']
    existing_st.equipment=cur_eq
    st=existing_st
    updated_student_count+=1
    log(db,u,'excel_import_update_student',st.id,f'parent={phone}')
   else:
    eq=eqdefault()
    for k in ('jersey','pants','practiceShirt'):eq[k]['size']=item[k]
    st=Student(
     name=item['name'],
     number=item['number'],
     campus=item['campus'],
     parentName=item['parentName'],
     parentPhone=phone,
     studentType=item['studentType'],
     planType=item['planType'],
     purchaseDate=item['purchaseDate'],
     expiryDate=item['expiryDate'],
     totalClasses=item['totalClasses'],
     remainingClasses=item['remainingClasses'],
     legacyClasses=item['legacyClasses'],
     totalLeaves=item['totalLeaves'],
     remainingLeaves=item['remainingLeaves'],
     equipment=eq
    )
    db.add(st);db.flush()
    new_student_count+=1
    log(db,u,'excel_import_student',st.id,f'parent={phone}')

   parent_u=user_cache.get(phone) or db.scalars(select(User).where(User.username==phone)).first()
   if not parent_u:
    parent_u=User(username=phone,name=valid_parent_name or item['parentName'] or item['name'],password_hash=DEFAULT_PARENT_HASH,password_plain=DEFAULT_PARENT_PASSWORD,role='parent',active=False,student_id=st.id)
    db.add(parent_u);db.flush()
    user_cache[phone]=parent_u
    new_parent_count+=1
   else:
    user_cache[phone]=parent_u
    if not parent_u.password_plain:
     parent_u.password_hash=DEFAULT_PARENT_HASH
     parent_u.password_plain=DEFAULT_PARENT_PASSWORD
    if not parent_u.student_id:
     parent_u.student_id=st.id
    if valid_parent_name and (not parent_u.name or parent_u.name=='未知'):
     parent_u.name=valid_parent_name
    if not existing_st:
     grouped_count+=1

  db.commit()
 except HTTPException:
  db.rollback()
  raise
 except Exception as ex:
  db.rollback()
  raise HTTPException(500,f'寫入資料庫時發生錯誤（{type(ex).__name__}: {str(ex)}）')

 summary_parts=[f'新增 {new_student_count} 位']
 if updated_student_count:
  summary_parts.append(f'自動覆寫更新 {updated_student_count} 位')
 if grouped_count:
  summary_parts.append(f'其中 {grouped_count} 位新學員自動歸入同家長帳號')
 parent_note=f'；新建 {new_parent_count} 組家長帳號（預設密碼 {DEFAULT_PARENT_PASSWORD}，預設停用，請由超級管理員點擊「啟用家長帳號」）' if new_parent_count else ''
 return {
  'ok':True,
  'imported':len(prepared),
  'created':new_student_count,
  'updated':updated_student_count,
  'message':f'成功處理 {len(prepared)} 位學員（{"、".join(summary_parts)}）{parent_note}'
 }

@app.post('/api/students/{sid}/activate-parent')
def activate_parent(sid:str,db=Depends(dbdep),u=Depends(auth)):
 roles(u,'superadmin')
 st=student(db,sid,True)
 phone=normalize_phone(st.parentPhone) or clean_text(st.parentPhone)
 account=find_parent_account(db,st)
 if not account:
  if not phone:raise HTTPException(400,'此學員缺少家長手機號碼，無法建立帳號')
  account=User(username=phone,name=st.parentName or st.name,password_hash=DEFAULT_PARENT_HASH,password_plain=DEFAULT_PARENT_PASSWORD,role='parent',active=True,student_id=st.id)
  db.add(account)
 else:
  if not account.password_plain:
   account.password_hash=DEFAULT_PARENT_HASH
   account.password_plain=DEFAULT_PARENT_PASSWORD
  account.active=True
 log(db,u,'activate_parent',sid,phone);db.commit();return {'ok':True,'active':True}

@app.patch('/api/students/{sid}/toggle-parent')
def toggle_parent(sid:str,db=Depends(dbdep),u=Depends(auth)):
 roles(u,'superadmin')
 st=student(db,sid,True)
 phone=normalize_phone(st.parentPhone) or clean_text(st.parentPhone)
 account=find_parent_account(db,st)
 if not account:
  if not phone:raise HTTPException(400,'此學員缺少家長手機號碼，無法建立帳號')
  account=User(username=phone,name=st.parentName or st.name,password_hash=DEFAULT_PARENT_HASH,password_plain=DEFAULT_PARENT_PASSWORD,role='parent',active=True,student_id=st.id)
  db.add(account)
  new_state=True
 else:
  new_state=not bool(account.active)
  account.active=new_state
  if new_state and not account.password_plain:
   account.password_hash=DEFAULT_PARENT_HASH
   account.password_plain=DEFAULT_PARENT_PASSWORD
  if not new_state:
   for sess in db.scalars(select(SessionToken).where(SessionToken.user_id==account.id)).all():db.delete(sess)
 log(db,u,'toggle_parent',sid,f'{phone} -> active={new_state}')
 db.commit();return {'ok':True,'active':new_state}