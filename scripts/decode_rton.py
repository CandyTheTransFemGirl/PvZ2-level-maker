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
            if not isinstance(k,str): raise ValueError(f'Invalid key {k!r}')
            v=self.value()
            if k in out:
                if k == '//' or k.startswith('#comment'):
                    # RTON allows repeated comment keys. Preserve their values
                    # under distinct comment names in editable JSON.
                    i=2
                    while f'{k}#{i}' in out: i+=1
                    k=f'{k}#{i}'
                else:
                    raise ValueError(f'Duplicate non-comment key {k!r} at {self.pos}')
            out[k]=v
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

def convert(src, dst):
    obj = Reader(src.read_bytes()).read()
    payload = json.dumps(obj, indent=2, ensure_ascii=False, allow_nan=False) + '\n'
    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp = dst.with_suffix(dst.suffix + '.tmp')
    tmp.write_text(payload, encoding='utf-8')
    tmp.replace(dst)
    return len(obj.get('objects', [])) if isinstance(obj.get('objects'), list) else None

def bulk(root, out):
    import subprocess, traceback
    files = subprocess.check_output(['git', '-C', str(root), 'ls-files', '-z']).decode('utf-8').split('\0')
    files = sorted(Path(x) for x in files if x and Path(x).suffix.lower() == '.rton')
    results = []
    for rel in files:
        src = root / rel
        dst = out / rel.with_suffix('.json')
        try:
            count = convert(src, dst)
            results.append({'input': rel.as_posix(), 'output': dst.relative_to(root).as_posix(), 'status': 'success', 'objects': count})
            print(f'OK {rel} -> {dst} ({count if count is not None else "non-level document"})', flush=True)
        except Exception as exc:
            results.append({'input': rel.as_posix(), 'status': 'failed', 'error': str(exc), 'previous_output_exists': dst.exists()})
            print(f'FAIL {rel}: {exc}', flush=True)
            traceback.print_exc()
    out.mkdir(parents=True, exist_ok=True)
    report = {'total': len(results), 'succeeded': sum(r['status']=='success' for r in results), 'failed': sum(r['status']=='failed' for r in results), 'files': results}
    (out / 'conversion-report.json').write_text(json.dumps(report, indent=2)+'\n', encoding='utf-8')
    print(json.dumps(report, indent=2))
    return 1 if not files or report['failed'] else 0

if __name__ == '__main__':
    if len(sys.argv) == 2 and sys.argv[1] == '--bulk':
        sys.exit(bulk(Path.cwd(), Path.cwd() / 'decoded'))
    if len(sys.argv) != 3:
        sys.exit('Usage: decode_rton.py INPUT OUTPUT | --bulk')
    src, dst = map(Path, sys.argv[1:])
    count = convert(src, dst)
    print(f'Decoded {src} to {dst}; objects: {count}')
