import json, struct, sys
from pathlib import Path

class Reader:
    def __init__(self, data):
        self.data, self.pos = data, 8
        self.ascii, self.unicode = [], []
        if data[:8] != b'RTON\x01\x00\x00\x00' or data[-4:] != b'DONE':
            raise ValueError('Expected RTON v1')
    def take(self,n):
        if self.pos+n > len(self.data): raise EOFError(self.pos)
        b=self.data[self.pos:self.pos+n]; self.pos+=n
        return b
    def byte(self): return self.take(1)[0]
    def expect(self,n):
        actual=self.byte()
        if actual!=n: raise ValueError(f'Expected {n:02x}, got {actual:02x} at {self.pos-1}')
    def var(self):
        n=0
        for shift in range(0,70,7):
            b=self.byte(); n|=(b&127)<<shift
            if b<128: return n
        raise ValueError('Invalid varint')
    def string(self,wide=False):
        if wide: self.var()
        return self.take(self.var()).decode('utf-8')
    def obj(self):
        out={}
        while self.data[self.pos]!=255:
            k=self.value()
            if not isinstance(k,str) or k in out: raise ValueError(f'Invalid or duplicate key {k!r}')
            out[k]=self.value()
        self.expect(255)
        return out
    def value(self):
        t=self.byte()
        if t in (0,1): return bool(t)
        if t in (9,11,17,19,33,39,65,71): return 0
        if t in (35,67): return 0.0
        formats={8:'b',10:'B',16:'h',18:'H',32:'i',34:'f',38:'I',64:'q',66:'d',70:'Q'}
        if t in formats:
            fmt='<'+formats[t]; return struct.unpack(fmt,self.take(struct.calcsize(fmt)))[0]
        if t in (36,40,68,72): return self.var()
        if t in (37,41,69,73):
            n=self.var(); return (n>>1)^-(n&1)
        if t in (129,130,144,146):
            s=self.string(t in (130,146))
            if t==144: self.ascii.append(s)
            if t==146: self.unicode.append(s)
            return s
        if t==145: return self.ascii[self.var()]
        if t==147: return self.unicode[self.var()]
        if t==132: return 'RTID(0)'
        if t==131:
            sub=self.byte()
            if sub==0: return 'RTID(0)'
            if sub==3:
                scope=self.string(True); name=self.string(True)
                return f'RTID({name}@{scope})'
            if sub==2:
                scope=self.string(True); a=self.var(); b=self.var()
                uid=int.from_bytes(self.take(4),'little')
                return f'RTID({b}.{a}.{uid:08x}@{scope})'
            raise ValueError(f'Unknown RTID subtype {sub}')
        if t==133: return self.obj()
        if t==134:
            self.expect(253); result=[self.value() for _ in range(self.var())]; self.expect(254)
            return result
        raise ValueError(f'Unsupported type 0x{t:02x} at {self.pos-1}')
    def read(self):
        out=self.obj()
        if self.take(4)!=b'DONE' or self.pos!=len(self.data): raise ValueError('Invalid ending')
        return out

if __name__=='__main__':
    src,dst=map(Path,sys.argv[1:3])
    obj=Reader(src.read_bytes()).read()
    assert any(o.get('objclass')=='LevelDefinition' for o in obj['objects'])
    dst.parent.mkdir(parents=True,exist_ok=True)
    dst.write_text(json.dumps(obj,indent=2,ensure_ascii=False,allow_nan=False)+'\n',encoding='utf-8')
    print(f'Decoded {len(obj["objects"])} objects to {dst}')
