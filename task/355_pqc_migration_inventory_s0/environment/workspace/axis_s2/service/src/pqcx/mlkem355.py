import hashlib
Q=3329; N=256; K=3; QINV=62209; MONT=2285
def brv7(x): return int(format(x,'07b')[::-1],2)
_z=[pow(17,brv7(i),Q)*MONT%Q for i in range(128)]
ZETAS=[x-Q if x>Q//2 else x for x in _z]
def montgomery_reduce(a):
    t=(a*QINV)&0xffff
    t=(a-t*Q)>>16
    return t
def barrett_reduce(a):
    v=((1<<26)+Q//2)//Q
    t=(v*a+(1<<25))>>26
    return a-t*Q
def ntt(r):
    r=list(r); k=1; ln=128
    while ln>=2:
        start=0
        while start<256:
            z=ZETAS[k]; k+=1
            for j in range(start,start+ln):
                t=montgomery_reduce(z*r[j+ln])
                r[j+ln]=barrett_reduce(r[j]-t)
                r[j]=barrett_reduce(r[j]+t)
            start+=2*ln
        ln//=2
    return [x%Q for x in r]
def invntt(r):
    r=list(r); k=127; ln=2
    while ln<=128:
        start=0
        while start<256:
            z=ZETAS[k]; k-=1
            for j in range(start,start+ln):
                t=r[j]
                r[j]=barrett_reduce(t+r[j+ln])
                r[j+ln]=montgomery_reduce(z*(r[j+ln]-t))
            start+=2*ln
        ln*=2
    return [montgomery_reduce(x*1441)%Q for x in r]
def basemul(a,b,z):
    r0=montgomery_reduce(a[1]*b[1]); r0=montgomery_reduce(r0*z); r0+=montgomery_reduce(a[0]*b[0])
    r1=montgomery_reduce(a[0]*b[1])+montgomery_reduce(a[1]*b[0])
    return [r0%Q,r1%Q]
def poly_basemul(a,b):
    r=[0]*256
    for i in range(64):
        x=basemul(a[4*i:4*i+2],b[4*i:4*i+2],ZETAS[64+i])
        y=basemul(a[4*i+2:4*i+4],b[4*i+2:4*i+4],(-ZETAS[64+i])%Q)
        r[4*i:4*i+2]=x; r[4*i+2:4*i+4]=y
    return r
def polyvec_basemul_acc(av,bv):
    acc=[0]*256
    for i in range(K):
        p=poly_basemul(av[i],bv[i]); acc=[barrett_reduce(acc[j]+p[j])%Q for j in range(256)]
    return acc
def cbd2(seed,nonce):
    buf=hashlib.shake_256(seed+bytes([nonce])).digest(128); r=[0]*256
    for i in range(32):
        t=int.from_bytes(buf[4*i:4*i+4],'little')
        d=(t&0x55555555)+((t>>1)&0x55555555)
        for j in range(8): r[8*i+j]=(d>>(4*j)&3)-(d>>(4*j+2)&3)
    return [x%Q for x in r]
def unpack12(b):
    out=[]
    for i in range(0,len(b),3):
        x=b[i]|(b[i+1]<<8)|(b[i+2]<<16); out.append(x&0xfff); out.append((x>>12)&0xfff)
    return out
def gen_matrix(rho, transpose):
    A=[[None]*K for _ in range(K)]
    for i in range(K):
        for j in range(K):
            x,y=(j,i) if transpose else (i,j)
            buf=hashlib.shake_128(rho+bytes([x,y])).digest(4096)
            c=[]
            for z in range(0,len(buf)-2,3):
                d1=buf[z]|((buf[z+1]&15)<<8)
                d2=(buf[z+1]>>4)|(buf[z+2]<<4)
                if d1<Q: c.append(d1)
                if d2<Q: c.append(d2)
                if len(c)>=256: break
            A[i][j]=c[:256]
    return A
def decompress(x,d): return ((x*Q)+(1<<(d-1)))>>d
def compress(x,d): return (((x<<d)+(Q//2))//Q)&((1<<d)-1)
def poly_frommsg(m):
    r=[0]*256
    for i in range(32):
        for j in range(8): r[8*i+j]=1665 if (m[i]>>j)&1 else 0
    return r
def poly_tomsg(p):
    out=bytearray(32)
    for i in range(32):
        for j in range(8): out[i]|=compress(p[8*i+j]%Q,1)<<j
    return bytes(out)
def pack_ct(u,v):
    bits=0; acc=0; ob=bytearray()
    for i in range(K):
        for x in u[i]:
            acc|=compress(x%Q,10)<<bits; bits+=10
            while bits>=8: ob.append(acc&0xff); acc>>=8; bits-=8
    for x in v:
        acc|=compress(x%Q,4)<<bits; bits+=4
        while bits>=8: ob.append(acc&0xff); acc>>=8; bits-=8
    return bytes(ob)
def unpack_ct(ct):
    u=[]; bits=0; acc=0; idx=0
    for i in range(K):
        poly=[]
        for _ in range(256):
            while bits<10: acc|=ct[idx]<<bits; idx+=1; bits+=8
            poly.append(decompress(acc&0x3ff,10)); acc>>=10; bits-=10
        u.append(poly)
    v=[]; bits=0; acc=0; idx=960
    for _ in range(256):
        while bits<4: acc|=ct[idx]<<bits; idx+=1; bits+=8
        v.append(decompress(acc&0xf,4)); acc>>=4; bits-=4
    return u,v
def encrypt(pk,m,r):
    t=unpack12(pk[:1152]); rho=pk[1152:1184]; tv=[t[256*i:256*(i+1)] for i in range(K)]
    A=gen_matrix(rho,True)
    rv=[cbd2(r,i) for i in range(K)]; e1=[cbd2(r,i+K) for i in range(K)]; e2=cbd2(r,2*K)
    rh=[ntt(x) for x in rv]
    u=[]
    for i in range(K):
        acc=[0]*256
        for j in range(K):
            p=poly_basemul(A[j][i],rh[j]); acc=[barrett_reduce(acc[k]+p[k])%Q for k in range(256)]
        ui=invntt(acc); u.append([barrett_reduce(ui[k]+e1[i][k])%Q for k in range(256)])
    acc=[0]*256
    for j in range(K):
        p=poly_basemul(tv[j],rh[j]); acc=[barrett_reduce(acc[k]+p[k])%Q for k in range(256)]
    vi=invntt(acc); msg=poly_frommsg(m)
    v=[barrett_reduce(vi[k]+e2[k]+msg[k])%Q for k in range(256)]
    return pack_ct(u,v)
def decrypt(sk,ct):
    s=unpack12(sk[:1152]); sv=[s[256*i:256*(i+1)] for i in range(K)]
    u,v=unpack_ct(ct)
    acc=[0]*256
    for j in range(K):
        p=poly_basemul(sv[j],ntt(u[j])); acc=[barrett_reduce(acc[k]+p[k])%Q for k in range(256)]
    w=invntt(acc)
    return poly_tomsg([(v[k]-w[k])%Q for k in range(256)])

R2=pow(MONT,2,Q); RINV=pow(MONT,-1,Q)
def invtrue(p): return [v*RINV%Q for v in invntt(p)]
def tomont(p): return [montgomery_reduce(v*R2)%Q for v in p]
def pack12(p):
    o=bytearray()
    for i in range(0,len(p),2):
        x=(p[i]&0xfff)|((p[i+1]&0xfff)<<12); o+=bytes([x&255,(x>>8)&255,(x>>16)&255])
    return bytes(o)
def keygen(seed, z=None):
    hs=hashlib.sha3_512(seed).digest(); rho,sigma=hs[:32],hs[32:]
    A=gen_matrix(rho,True)
    s=[cbd2(sigma,i) for i in range(K)]; e=[cbd2(sigma,i+K) for i in range(K)]
    sh=[ntt(x) for x in s]; eh=[ntt(x) for x in e]
    t=[]
    for i in range(K):
        acc=[0]*256
        for j in range(K):
            p=poly_basemul(A[i][j],sh[j]); acc=[barrett_reduce(acc[x]+p[x])%Q for x in range(256)]
        acc=tomont(acc)
        t.append([barrett_reduce(acc[x]+eh[i][x])%Q for x in range(256)])
    pk=b"".join(pack12(p) for p in t)+rho
    sk=b"".join(pack12(p) for p in sh)+pk+hashlib.sha3_256(pk).digest()+(z or bytes(32))
    return pk,sk,rho
def encrypt(pk,m,r):
    t=unpack12(pk[:1152]); rho=pk[1152:1184]; tv=[t[256*i:256*(i+1)] for i in range(K)]
    A=gen_matrix(rho,True)
    rv=[cbd2(r,i) for i in range(K)]; e1=[cbd2(r,i+K) for i in range(K)]; e2=cbd2(r,2*K)
    rh=[ntt(x) for x in rv]
    u=[]
    for i in range(K):
        acc=[0]*256
        for j in range(K):
            p=poly_basemul(A[j][i],rh[j]); acc=[barrett_reduce(acc[x]+p[x])%Q for x in range(256)]
        ui=invntt(acc); u.append([barrett_reduce(ui[x]+e1[i][x])%Q for x in range(256)])
    acc=[0]*256
    for j in range(K):
        p=poly_basemul(tv[j],rh[j]); acc=[barrett_reduce(acc[x]+p[x])%Q for x in range(256)]
    vi=invntt(acc); msg=poly_frommsg(m)
    v=[barrett_reduce(vi[x]+e2[x]+msg[x])%Q for x in range(256)]
    return pack_ct(u,v)
def decrypt(sk,ct):
    s=unpack12(sk[:1152]); sv=[s[256*i:256*(i+1)] for i in range(K)]
    u,v=unpack_ct(ct)
    acc=[0]*256
    for j in range(K):
        p=poly_basemul(sv[j],ntt(u[j])); acc=[barrett_reduce(acc[x]+p[x])%Q for x in range(256)]
    w=invntt(acc)
    return poly_tomsg([(v[x]-w[x])%Q for x in range(256)])
def encaps_deterministic(pk,m):
    G=hashlib.sha3_512(m+hashlib.sha3_256(pk).digest()).digest()
    return encrypt(pk,m,G[32:]), G[:32]
def decaps_expected(sk,ct):
    pk=sk[1152:2336]; h=sk[2336:2368]; z=sk[2368:2400]
    m=decrypt(sk,ct)
    G=hashlib.sha3_512(m+hashlib.sha3_256(pk).digest()).digest()
    if encrypt(pk,m,G[32:])==ct: return G[:32], True
    return hashlib.shake_256(z+ct).digest(32), False
