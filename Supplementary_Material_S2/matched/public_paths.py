"""Local measurement implementations of the native public handover equations."""
import hashlib
import hmac
import secrets
from dataclasses import dataclass
from groups import A, L


def fixed(x, n=20):
    return int(x).to_bytes(n,"big")


def scalar(curve):
    return secrets.randbelow(curve.n-1)+1


def digest(label, *fields):
    return hashlib.sha256(label + b"".join(fields)).digest()[:20]


def hs(curve, label, *fields):
    return int.from_bytes(digest(label,*fields),"big") % curve.n


def xor(a,b):
    if len(a) != len(b):
        raise ValueError("mask length")
    return bytes(x^y for x,y in zip(a,b))


def ident(i,n):
    return fixed(i+1,n)


def equal(a,b):
    if not hmac.compare_digest(a,b):
        raise ValueError("native verification failed")


def fresh(sent, now):
    if not 0 <= now-int.from_bytes(sent,"big") <= 1000:
        raise ValueError("timestamp outside the benchmark freshness window")


@dataclass
class Cred:
    identity: bytes
    pub: bytes
    secret: int
    cert: bytes
    user_scalar: int


class Aha:
    def __init__(self):
        self.master = scalar(A)
        self.pub = A.mul(self.master)

    def enroll(self,i,satellite):
        identity = ident(i,13)
        k,v = scalar(A),scalar(A)
        pk = A.mul(k)
        cert = A.mul(v,pk)
        x = int.from_bytes(cert[:20],"big") % A.n
        prefix = (identity,fixed(x),pk,self.pub) if satellite else (fixed(x),cert,self.pub)
        e = hs(A,b"1",*prefix)
        authority_sig=(e+x*self.master)*pow(v,-1,A.n) % A.n
        equal(A.mul(authority_sig,A.mul(v)), A.add(A.mul(e),A.mul(x,self.pub)))
        sk=authority_sig*pow(k,-1,A.n) % A.n
        return Cred(identity,pk,sk,cert,k)

    def sign(self,cred,z,e):
        point = A.mul(z,cred.cert)
        r = (e+int.from_bytes(point[:20],"big")) % A.n
        s = (z-r*cred.secret)*pow(1+cred.secret,-1,A.n) % A.n
        return fixed(r)+fixed(s)

    def verify_sig(self,cred,signature,e,satellite):
        r,s = int.from_bytes(signature[:20],"big"),int.from_bytes(signature[20:],"big")
        x = int.from_bytes(cred.cert[:20],"big") % A.n
        prefix = (cred.identity,fixed(x),cred.pub,self.pub) if satellite else (fixed(x),cred.cert,self.pub)
        en = hs(A,b"1",*prefix)
        t = (r+s)%A.n
        recovered=A.add(A.mul(s,cred.cert),A.add(A.mul(t*en % A.n),A.mul(t*x % A.n,self.pub)))
        if (e+int.from_bytes(recovered[:20],"big")) % A.n != r:
            raise ValueError("access signature")

    def access_request(self,user,prev,stamp):
        z = scalar(A)
        old = A.mul(z,user.cert)
        mask=bytearray(digest(b"2",A.mul(user.user_scalar,self.pub),prev.identity,stamp)[:13])
        mask[0] &= 15
        tid=xor(user.identity,mask)
        e=hs(A,b"1",tid,prev.identity,old,user.cert,stamp)
        sig=self.sign(user,z,e)
        return (tid,prev.identity,old,user.cert,sig,stamp),z

    def access_reply(self,user,prev,req,stamp,now):
        tid,sid,old,ucert,sig,t1=req
        fresh(t1,now)
        equal(sid,prev.identity)
        equal(ucert,user.cert)
        self.verify_sig(user,sig,hs(A,b"1",tid,sid,old,ucert,t1),False)
        k=scalar(A)
        pk,pp=A.mul(k,prev.cert),A.mul(k,ucert)
        key=digest(b"4",A.mul(k,old),tid,sid,old,pk,t1,stamp)
        e=hs(A,b"1",tid,sid,ucert,prev.cert,pp,key,stamp)
        return (pk,prev.cert,pp,self.sign(prev,k,e),stamp),key

    def access_finish(self,user,prev,req,z,rep,now):
        tid,sid,old,ucert,_,t1=req
        pk,cert,pp,sig,t2=rep
        fresh(t2,now)
        equal(cert,prev.cert)
        key=digest(b"4",A.mul(z,pp),tid,sid,old,pk,t1,t2)
        self.verify_sig(prev,sig,hs(A,b"1",tid,sid,ucert,cert,pp,key,t2),True)
        return key

    @staticmethod
    def vector(req,prevkey,nextid,include=True):
        tid,prev,old,cert,_,_=req
        rand=fixed(scalar(A))
        av=digest(b"3",rand,tid,prev,nextid,cert,old,prevkey)
        xres=digest(b"3",rand,av,prevkey)
        return (tid,cert,rand,av,xres)+((old,) if include else ())

    @staticmethod
    def challenge(vec,prev,nextid,stamp,cached=None):
        tid,cert,rand,av,_=vec[:5]
        old=vec[5] if len(vec)==6 else cached
        if old is None:
            raise ValueError("missing access public point")
        v=scalar(A)
        ppk=A.mul(v,cert)
        key=digest(b"4",A.mul(v,old),tid,prev,nextid,stamp)
        auth=digest(b"3",rand,av,ppk,key,stamp)
        return (rand,nextid,ppk,auth,stamp),key

    @staticmethod
    def respond(req,z,userkey,ch,stamp,now):
        tid,prev,old,cert,_,_=req
        rand,nextid,ppk,auth,t3=ch
        fresh(t3,now)
        av=digest(b"3",rand,tid,prev,nextid,cert,old,userkey)
        key=digest(b"4",A.mul(z,ppk),tid,prev,nextid,t3)
        equal(auth,digest(b"3",rand,av,ppk,key,t3))
        xres=digest(b"3",rand,av,userkey)
        return (digest(b"3",rand,xres,key,stamp),stamp),key

    @staticmethod
    def accept(vec,key,response,now):
        mac,stamp=response
        fresh(stamp,now)
        equal(mac,digest(b"3",vec[2],vec[4],key,stamp))


def mask4(point):
    # h4's codomain covers a 20-byte pseudonym plus a 128-byte EC point.
    return b"".join(digest(b"4",point,fixed(i,1)) for i in range(8))[:148]


class Lpha:
    def __init__(self):
        self.master=scalar(L)
        self.pub=L.mul(self.master)

    def binding(self,tid,pk,satellite):
        if satellite:
            return hs(L,b"3",tid,pk)
        return hs(L,b"2",tid,pk,self.pub)

    def enroll(self,i,satellite,tid=None):
        identity=ident(i,20)
        qi=scalar(L)
        tid=tid or digest(b"1",identity,fixed(qi))
        pk=L.mul(qi)
        sk=(qi+self.binding(tid,pk,satellite)*self.master)%L.n
        return Cred(identity,pk,sk,tid,qi)

    def update(self,old,oldcred,satellite):
        replacement=self.enroll(int.from_bytes(oldcred.identity,"big")-1,satellite,oldcred.cert)
        h=hs(L,b"3",oldcred.identity,replacement.pub)
        certificate=(replacement.secret-h*oldcred.secret)%L.n
        # Verify the update using old/new public verification keys and certificate.
        prior=L.add(oldcred.pub,L.mul(old.binding(oldcred.cert,oldcred.pub,satellite),old.pub))
        new=L.add(replacement.pub,L.mul(self.binding(replacement.cert,replacement.pub,satellite),self.pub))
        equal(L.add(L.mul(certificate),L.mul(h,prior)),new)
        assert (certificate+h*oldcred.secret)%L.n == replacement.secret
        return replacement,(fixed(certificate),replacement.pub,self.pub)

    def request(self,user,advert,stamp):
        tid,pk=advert
        ri=scalar(L)
        Ri=L.mul(ri)
        Q=L.add(pk,L.mul(self.binding(tid,pk,True),self.pub))
        M=L.mul(ri,Q)
        N=xor(mask4(M),user.cert+user.pub)
        sig=(ri+hs(L,b"2",stamp,Ri,M)*user.secret)%L.n
        return (N,Ri,fixed(sig),stamp),(ri,Ri,M)

    def accept(self,target,request,stamp,now,seen):
        N,Ri,sigma,t1=request
        fresh(t1,now)
        if Ri in seen:
            raise ValueError("duplicate request")
        seen.add(Ri)
        M=L.mul(target.secret,Ri)
        identity=xor(mask4(M),N)
        tid,pk=identity[:20],identity[20:]
        vk=L.add(pk,L.mul(self.binding(tid,pk,False),self.pub))
        expected=L.add(Ri,L.mul(hs(L,b"2",t1,Ri,M),vk))
        equal(L.mul(int.from_bytes(sigma,"big")),expected)
        rj=scalar(L)
        Rj=L.mul(rj)
        key=L.add(M,L.mul(hs(L,b"3",stamp,Rj)*rj % L.n,Ri))
        token=digest(b"5",target.cert,Ri,Rj,key)
        return (Rj,target.cert,token,stamp),key

    def finish(self,advert,state,reply,now,seen):
        ri,Ri,M=state
        Rj,tid,token,stamp=reply
        fresh(stamp,now)
        equal(tid,advert[0])
        if Rj in seen:
            raise ValueError("duplicate reply")
        seen.add(Rj)
        key=L.add(M,L.mul(hs(L,b"3",stamp,Rj)*ri % L.n,Rj))
        equal(token,digest(b"5",tid,Ri,Rj,key))
        return key
