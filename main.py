from fastapi import FastAPI,Depends,HTTPException,status
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from datetime import datetime, timedelta
from jose import JWTError, jwt
from passlib.context import CryptContext
from pydantic import BaseModel
from dotenv import load_dotenv
import os
app = FastAPI()

load_dotenv()

SECRET_KEY = os.getenv("SECRET_KEY")
ALGORITHM = os.getenv("ALGORITHM")
ACCESS_TOKEN_EXPIRE_MINUTES = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES"))


fake_db={
    "Haseeb":{
        "username":"Haseebx016",
        "email":"haseebahmad0160@gmail.com",
        "full_name":"Haseeb Ahmad",
        "hashed_password":"",
        "disabled":False
    }
}

class Token(BaseModel):
    access_token: str
    token_type: str
    
class TokenData(BaseModel):
    username: str | None= None 
class User(BaseModel):
    username: str 
    email: str | None = None
    disabled:  bool | None = None
    full_name: str | None = None
class UserinDB(User):
    hashed_password : str
    
pwd_context= CryptContext(schemes=["bcrypt"],deprecated="auto")
oauth_2_scheme= OAuth2PasswordBearer(tokenUrl="token")


def verify_password(plain_password, hash_password):
    return pwd_context.verify(plain_password,hash_password)

def get_password_hash(password):
    return pwd_context.hash(password)

def get_UserData_from_DB(db, username: str):
    if username in db:
        user_data=db[username]
        return UserinDB(**user_data)
    
    
def authentication_user(db,usernmae:str,password:str):
    user= get_UserData_from_DB(db,usernmae)
    if not user:
        return False
    if not verify_password(password,user.hashed_password):
        return False
    
    return user

def create_access_tokens(data:dict, expires_delta: timedelta | None= None):
    # copying the info in data and creating a copy of it so that it os not damaged
    to_encode=data.copy()
    
    # checking if Expire_delta means expire time is provided or not
    if expires_delta:
        # if delta time is provided add 15 minutes in the current time. the utcnow() function gives us the current timestamo
        expire = datetime.utcnow()+ expires_delta
    else:
        #if time is not provided then set default time as 15 minutes
        expire= datetime.utcnow()+ timedelta(minutes=15)
        
        # if expiration time is not added in the dict then i will add it . if it exists it will be update
    to_encode.update(
        {
            "exp":expire
        }
    )
    # converting it to jwt token
    encoded_jwt= jwt.encode(to_encode,SECRET_KEY,ALGORITHM)
    
    return encoded_jwt

async def get_current_user(token: str = Depends(oauth_2_scheme)):
    # Creating exception here to handle it at runtime
    credential_exception=HTTPException(status_code=status.HTTP_401_UNAUTHORIZED,detail="Unvalid data credentials",headers={"WWW-Authenticate":"Bearer"})
    
    try:
        # here creating a payload
        payload= jwt.decode(token,SECRET_KEY, algorithms=[ALGORITHM])
        username:str= payload.get("sub")
        if username is None:
            raise credential_exception
        
        token_data= TokenData(username)
    except JWTError:
        raise credential_exception
    
    user= get_UserData_from_DB(db,token_data.username)
    if user is None:
        raise credential_exception
    return user

@app.get("/")
def greet():
    return {"Server is running now"}