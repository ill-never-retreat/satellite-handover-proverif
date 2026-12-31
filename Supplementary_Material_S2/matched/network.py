"""A shared virtual network. Role computation uses the actual local monotonic clock."""
import hashlib
import itertools
import random
import sqlite3
import time
from dataclasses import dataclass

HORIZON=1000.
TIMEOUT=50.
COHORTS=("normal","loss","withdrawal")
SCHEMES=("CRT","AHA","LPHA","AHA-cache","AHA-on-demand")
TRC_CAPACITY=6120


@dataclass(frozen=True)
class Schedule:
    cohort: str
    cold: bool
    direction: str
    left: float
    right: float
    replacement: float
    reset_context: bool
    prep_loss: bool=False
    extra_loss: bool=False
    stale: bool=False

    @classmethod
    def sample(cls,index,cohort,seed):
        rng=random.Random((seed*1000003+index)*13+COHORTS.index(cohort))
        cold=rng.random()<0.2
        direction=rng.choice(("U","D","UD"))
        start=rng.choice((-2.,4.,12.,22.))
        end=rng.uniform(45,235) if rng.random()>.065 else 1200.
        replacement=rng.uniform(65,250) if rng.random()>.08 else 1200.
        return cls(cohort,cold,direction,start,end,replacement,rng.random()<.5)

    def available(self,now):
        if self.cohort!="withdrawal" or now<0: return (0,1,2)
        return (3,4,5) if now>=self.replacement else ()


class Lost(Exception):
    pass


class Deadline(Exception):
    pass


def msg(parts):
    return (parts,) if isinstance(parts,bytes) else tuple(parts)


class Clock:
    def __init__(self,schedule,identifier,scheme,share,db):
        self.schedule,self.scheme,self.identifier=schedule,scheme,identifier
        self.t=-61000. if schedule.stale else (0. if schedule.cold else -180.)
        self.start=self.t
        self.base=100000000+identifier*2000
        self.events=[]
        self.target=-1
        self.attempt=0
        self.generation=0
        self.charge=share
        self.db=db
        self.accepted=self.returned=self.ready=None
        self.accepted_attempts=[]
        self.native=[]
        self.drained=0
        self.reissued=0
        self.unused=0
        self.initial_unavailable=False
        self.hops=0
        self.bylink={}
        self.last_send=0.
        self.drops=0

    def event(self,name,start,end,*fields):
        self.events.append([name,round(start,6),round(end,6),self.attempt,self.target,self.generation,*fields])

    def advance(self,t):
        self.t=t
        if self.t>HORIZON:
            self.t=HORIZON
            raise Deadline

    def stamp(self):
        return int(self.base+self.t).to_bytes(4,"big")

    def now(self):
        return int(self.base+self.t)

    def cpu(self,name,fn,*args):
        start=self.t
        a=time.perf_counter_ns()
        out=fn(*args)
        dt=(time.perf_counter_ns()-a)/1e6
        self.event("cpu",start,start+dt,name)
        self.advance(start+dt)
        return out

    def hop(self,stage,direction,fields,payload=0):
        if self.t>=HORIZON: raise Deadline
        fields=msg(fields)
        wire=b"".join(fields)
        size=len(wire)
        control=8*(size-payload)
        self.charge+=control
        self.bylink[direction]=self.bylink.get(direction,0)+control
        begin=self.t
        self.last_send=begin+8*size/1000.
        finish=self.last_send+10.
        s=self.schedule
        failed=(s.cohort=="loss" and direction in ("U","D") and direction in s.direction
                and begin<s.right and finish>s.left)
        if s.prep_loss and stage in ("crt.relay","aha.access.up","lpha.broadcast") and self.drops==0: failed=True
        if s.extra_loss and self.generation>=2 and stage=="crt.activation" and self.drops==3: failed=True
        self.hops+=1
        status="lost" if failed else ("censored" if finish>HORIZON else "received")
        self.event("send",begin,finish,stage,direction,size,payload,status)
        if failed:
            self.drops+=1
            self.advance(self.last_send+TIMEOUT)
            raise Lost
        self.advance(finish)
        # Rebuild receiver fields from the bytes crossing this link.
        out=[]
        offset=0
        for field in fields:
            end=offset+len(field)
            out.append(wire[offset:end])
            offset=end
        return tuple(out)

    def wait_targets(self):
        if not self.schedule.available(self.t):
            self.initial_unavailable=True
            begin=self.t
            until=self.schedule.replacement
            self.event("wait",begin,min(until,HORIZON),"target opportunity")
            self.advance(max(begin,until))

    def mark(self,event):
        self.event(event,self.t,self.t)
        if event=="accept":
            self.accepted_attempts.append(self.attempt)
            if self.accepted is None: self.accepted=self.t
        elif event=="return":
            assert self.attempt in self.accepted_attempts
            self.returned=self.t
        elif event=="native": self.native.append(self.t)

    def check_slot(self,credential):
        count=self.db.execute("SELECT count(*) FROM accepted WHERE target=?", (self.target,)).fetchone()[0]
        hit=self.db.execute("SELECT 1 FROM accepted WHERE target=? AND credential=?",
                            (self.target,credential)).fetchone()
        if count>=TRC_CAPACITY or hit is not None:
            raise ValueError("replay record present or target at capacity")

    def precheck(self,credential):
        with self.db:
            self.db.execute("DELETE FROM accepted WHERE target=? AND expiry<?",
                            (self.target,self.now()//1000))
            self.check_slot(credential)

    def commit(self,credential,expiry,skew,lifetime):
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            if not -skew <= expiry-self.now()//1000 <= lifetime+skew:
                raise ValueError("inadmissible expiration at commit")
            self.check_slot(credential)
            self.db.execute("INSERT INTO accepted VALUES (?,?,?)",
                            (self.target,credential,expiry+skew))
        return True


def connect(filename):
    db=sqlite3.connect(filename)
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("PRAGMA synchronous=FULL")
    db.execute("CREATE TABLE IF NOT EXISTS accepted(target INTEGER, credential BLOB, expiry INTEGER, PRIMARY KEY(target,credential))")
    db.commit()
    return db
