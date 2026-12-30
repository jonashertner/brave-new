/**
 * Self-contained offline HTML file builder for brave.new.
 *
 * Security invariants:
 *   1. The unlock code or password is NEVER embedded inside the generated HTML file.
 *   2. Zero external URLs, zero external fonts, strict offline CSP (connect-src 'none').
 *   3. Compact Swiss Optical wrapper (<= 14 KB with default XChaCha20 + AES-256-GCM dual-cipher
 *      cascade, < 12 KB legacy) decodes BNE2 chunked CMT-4 + size-hiding padding + BNP2 offline.
 *   4. Accepts Crockford Base32 grouped unlock codes, base64url keys, or pasted #k.<key> links.
 */

function bytesToBase64(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i += 0x8000) {
    bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(bin);
}

const OFFLINE_ARGON2ID_SCRIPT = `const _a2Bne2=(()=>{
const IVL=new Uint32Array([0xf3bcc908,0x84caa73b,0xfe94f82b,0x5f1d36f1,0xade682d1,0x2b3e6c1f,0xfb41bd6b,0x137e2179]);
const IVH=new Uint32Array([0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19]);
const SIG=new Uint8Array([0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,14,10,4,8,9,15,13,6,1,12,0,2,11,7,5,3,11,8,12,0,5,2,15,13,10,14,3,6,7,1,9,4,7,9,3,1,13,12,11,14,2,6,5,10,4,0,15,8,9,0,5,7,2,4,10,15,14,1,11,12,6,8,3,13,2,12,6,10,0,11,8,3,4,13,7,5,15,14,1,9,12,5,1,15,14,13,4,10,0,7,6,3,9,2,8,11,13,11,7,14,12,1,3,9,5,0,15,4,8,6,2,10,6,15,14,9,11,3,0,8,12,2,13,7,1,4,10,5,10,2,8,4,7,6,1,5,15,11,9,14,3,12,13,0]);
const vL=new Uint32Array(16),vH=new Uint32Array(16),mL=new Uint32Array(16),mH=new Uint32Array(16);
const wl=(b,o,v)=>{b[o]=v&255;b[o+1]=(v>>>8)&255;b[o+2]=(v>>>16)&255;b[o+3]=(v>>>24)&255};
const bG=(a,b,c,d,xL,xH,yL,yH)=>{
let aL=vL[a],aH=vH[a],bL=vL[b],bH=vH[b],cL=vL[c],cH=vH[c],dL=vL[d],dH=vH[d],lo,cy,tL,tH;
lo=aL+bL+xL;cy=Math.floor(lo/4294967296);aL=lo>>>0;aH=(aH+bH+xH+cy)>>>0;
tL=(dL^aL)>>>0;tH=(dH^aH)>>>0;dL=tH;dH=tL;
lo=cL+dL;cy=lo>=4294967296?1:0;cL=lo>>>0;cH=(cH+dH+cy)>>>0;
tL=(bL^cL)>>>0;tH=(bH^cH)>>>0;bL=((tL>>>24)|(tH<<8))>>>0;bH=((tH>>>24)|(tL<<8))>>>0;
lo=aL+bL+yL;cy=Math.floor(lo/4294967296);aL=lo>>>0;aH=(aH+bH+yH+cy)>>>0;
tL=(dL^aL)>>>0;tH=(dH^aH)>>>0;dL=((tL>>>16)|(tH<<16))>>>0;dH=((tH>>>16)|(tL<<16))>>>0;
lo=cL+dL;cy=lo>=4294967296?1:0;cL=lo>>>0;cH=(cH+dH+cy)>>>0;
tL=(bL^cL)>>>0;tH=(bH^cH)>>>0;bL=((tL<<1)|(tH>>>31))>>>0;bH=((tH<<1)|(tL>>>31))>>>0;
vL[a]=aL;vH[a]=aH;vL[b]=bL;vH[b]=bH;vL[c]=cL;vH[c]=cH;vL[d]=dL;vH[d]=dH;
};
const bC=(hL,hH,blk,off,tL,tH,last)=>{
for(let i=0;i<8;i++){vL[i]=hL[i];vH[i]=hH[i];vL[i+8]=IVL[i];vH[i+8]=IVH[i]}
vL[12]=(vL[12]^tL)>>>0;vH[12]=(vH[12]^tH)>>>0;if(last){vL[14]=(~vL[14])>>>0;vH[14]=(~vH[14])>>>0}
for(let i=0;i<16;i++){const p=off+(i<<3);mL[i]=(blk[p]|(blk[p+1]<<8)|(blk[p+2]<<16)|(blk[p+3]<<24))>>>0;mH[i]=(blk[p+4]|(blk[p+5]<<8)|(blk[p+6]<<16)|(blk[p+7]<<24))>>>0}
for(let r=0;r<12;r++){const s=(r%10)*16;
bG(0,4,8,12,mL[SIG[s]],mH[SIG[s]],mL[SIG[s+1]],mH[SIG[s+1]]);bG(1,5,9,13,mL[SIG[s+2]],mH[SIG[s+2]],mL[SIG[s+3]],mH[SIG[s+3]]);
bG(2,6,10,14,mL[SIG[s+4]],mH[SIG[s+4]],mL[SIG[s+5]],mH[SIG[s+5]]);bG(3,7,11,15,mL[SIG[s+6]],mH[SIG[s+6]],mL[SIG[s+7]],mH[SIG[s+7]]);
bG(0,5,10,15,mL[SIG[s+8]],mH[SIG[s+8]],mL[SIG[s+9]],mH[SIG[s+9]]);bG(1,6,11,12,mL[SIG[s+10]],mH[SIG[s+10]],mL[SIG[s+11]],mH[SIG[s+11]]);
bG(2,7,8,13,mL[SIG[s+12]],mH[SIG[s+12]],mL[SIG[s+13]],mH[SIG[s+13]]);bG(3,4,9,14,mL[SIG[s+14]],mH[SIG[s+14]],mL[SIG[s+15]],mH[SIG[s+15]]);
}
for(let i=0;i<8;i++){hL[i]=(hL[i]^vL[i]^vL[i+8])>>>0;hH[i]=(hH[i]^vH[i]^vH[i+8])>>>0}
};
const b2b=(msg,ol)=>{
const hL=new Uint32Array(IVL),hH=new Uint32Array(IVH);hL[0]=(hL[0]^0x01010000^ol)>>>0;
let tL=0,tH=0,off=0,len=msg.length;
while(len-off>128){const n=tL+128;if(n>=4294967296)tH=(tH+1)>>>0;tL=n>>>0;bC(hL,hH,msg,off,tL,tH,false);off+=128}
const lb=new Uint8Array(128),rem=len-off;if(rem>0)lb.set(msg.subarray(off,len),0);
const n=tL+rem;if(n>=4294967296)tH=(tH+1)>>>0;tL=n>>>0;bC(hL,hH,lb,0,tL,tH,true);
const out=new Uint8Array(ol);for(let i=0;i<ol;i++){const w=i>>>3,b=i&7;out[i]=b<4?(hL[w]>>>(b*8))&255:(hH[w]>>>((b-4)*8))&255}
lb.fill(0);hL.fill(0);hH.fill(0);return out;
};
const b2L=(inp,ol)=>{
const pf=new Uint8Array(4+inp.length);wl(pf,0,ol);pf.set(inp,4);
if(ol<=64){const r=b2b(pf,ol);pf.fill(0);return r}
const out=new Uint8Array(ol);let v=b2b(pf,64);pf.fill(0);out.set(v.subarray(0,32),0);
let pos=32,rem=ol-32;while(rem>64){const nx=b2b(v,64);v.fill(0);v=nx;out.set(v.subarray(0,32),pos);pos+=32;rem-=32}
const fc=b2b(v,rem);v.fill(0);out.set(fc,pos);fc.fill(0);return out;
};
const gb=(buf,ia,ib,ic,id)=>{
const pa=ia<<1,pb=ib<<1,pc=ic<<1,pd=id<<1;
let aL=buf[pa],aH=buf[pa+1],bL=buf[pb],bH=buf[pb+1],cL=buf[pc],cH=buf[pc+1],dL=buf[pd],dH=buf[pd+1],x0,x1,y0,y1,p00,p01,p10,p11,mid,ml,mh,t2H,t2L,lo,cy,tL,tH;
x0=aL&65535;x1=aL>>>16;y0=bL&65535;y1=bL>>>16;p00=x0*y0;p01=x0*y1;p10=x1*y0;p11=x1*y1;mid=(p00>>>16)+(p01&65535)+(p10&65535);ml=((p00&65535)|((mid&65535)<<16))>>>0;mh=(p11+(p01>>>16)+(p10>>>16)+(mid>>>16))>>>0;t2H=((mh<<1)|(ml>>>31))>>>0;t2L=(ml<<1)>>>0;lo=aL+bL+t2L;cy=Math.floor(lo/4294967296);aL=lo>>>0;aH=(aH+bH+t2H+cy)>>>0;
tL=(dL^aL)>>>0;tH=(dH^aH)>>>0;dL=tH;dH=tL;
x0=cL&65535;x1=cL>>>16;y0=dL&65535;y1=dL>>>16;p00=x0*y0;p01=x0*y1;p10=x1*y0;p11=x1*y1;mid=(p00>>>16)+(p01&65535)+(p10&65535);ml=((p00&65535)|((mid&65535)<<16))>>>0;mh=(p11+(p01>>>16)+(p10>>>16)+(mid>>>16))>>>0;t2H=((mh<<1)|(ml>>>31))>>>0;t2L=(ml<<1)>>>0;lo=cL+dL+t2L;cy=Math.floor(lo/4294967296);cL=lo>>>0;cH=(cH+dH+t2H+cy)>>>0;
tL=(bL^cL)>>>0;tH=(bH^cH)>>>0;bL=((tL>>>24)|(tH<<8))>>>0;bH=((tH>>>24)|(tL<<8))>>>0;
x0=aL&65535;x1=aL>>>16;y0=bL&65535;y1=bL>>>16;p00=x0*y0;p01=x0*y1;p10=x1*y0;p11=x1*y1;mid=(p00>>>16)+(p01&65535)+(p10&65535);ml=((p00&65535)|((mid&65535)<<16))>>>0;mh=(p11+(p01>>>16)+(p10>>>16)+(mid>>>16))>>>0;t2H=((mh<<1)|(ml>>>31))>>>0;t2L=(ml<<1)>>>0;lo=aL+bL+t2L;cy=Math.floor(lo/4294967296);aL=lo>>>0;aH=(aH+bH+t2H+cy)>>>0;
tL=(dL^aL)>>>0;tH=(dH^aH)>>>0;dL=((tL>>>16)|(tH<<16))>>>0;dH=((tH>>>16)|(tL<<16))>>>0;
x0=cL&65535;x1=cL>>>16;y0=dL&65535;y1=dL>>>16;p00=x0*y0;p01=x0*y1;p10=x1*y0;p11=x1*y1;mid=(p00>>>16)+(p01&65535)+(p10&65535);ml=((p00&65535)|((mid&65535)<<16))>>>0;mh=(p11+(p01>>>16)+(p10>>>16)+(mid>>>16))>>>0;t2H=((mh<<1)|(ml>>>31))>>>0;t2L=(ml<<1)>>>0;lo=cL+dL+t2L;cy=Math.floor(lo/4294967296);cL=lo>>>0;cH=(cH+dH+t2H+cy)>>>0;
tL=(bL^cL)>>>0;tH=(bH^cH)>>>0;bL=((tL<<1)|(tH>>>31))>>>0;bH=((tH<<1)|(tL>>>31))>>>0;
buf[pa]=aL;buf[pa+1]=aH;buf[pb]=bL;buf[pb+1]=bH;buf[pc]=cL;buf[pc+1]=cH;buf[pd]=dL;buf[pd+1]=dH;
};
const perm=(z,a,b,c,d,e,f,g,h,i,j,k,l,m,n,o,p)=>{gb(z,a,e,i,m);gb(z,b,f,j,n);gb(z,c,g,k,o);gb(z,d,h,l,p);gb(z,a,f,k,p);gb(z,b,g,l,m);gb(z,c,h,i,n);gb(z,d,e,j,o)};
const comp=(dst,dO,x,xO,y,yO,rB,zB,xr)=>{
for(let i=0;i<256;i++){const v=(x[xO+i]^y[yO+i])>>>0;rB[i]=v;zB[i]=v}
for(let r=0;r<8;r++){const b=r<<4;perm(zB,b,b+1,b+2,b+3,b+4,b+5,b+6,b+7,b+8,b+9,b+10,b+11,b+12,b+13,b+14,b+15)}
for(let c=0;c<8;c++){const k=c<<1;perm(zB,k,k+1,k+16,k+17,k+32,k+33,k+48,k+49,k+64,k+65,k+80,k+81,k+96,k+97,k+112,k+113)}
if(xr){for(let i=0;i<256;i++)dst[dO+i]=(dst[dO+i]^zB[i]^rB[i])>>>0}
else{for(let i=0;i<256;i++)dst[dO+i]=(zB[i]^rB[i])>>>0}
};
const mh32=(a,b)=>{const a0=a&65535,a1=a>>>16,b0=b&65535,b1=b>>>16,p00=a0*b0,p01=a0*b1,p10=a1*b0,p11=a1*b1,mid=(p00>>>16)+(p01&65535)+(p10&65535);return(p11+(p01>>>16)+(p10>>>16)+(mid>>>16))>>>0};
return (P,S,prof)=>{
const m=prof===2?262144:65536,t=prof===2?4:3,X=new TextEncoder().encode("brave.new/bne2/argon2id/v2");
const h0i=new Uint8Array(40+P.length+S.length+X.length);let o=0;
wl(h0i,o,1);o+=4;wl(h0i,o,32);o+=4;wl(h0i,o,m);o+=4;wl(h0i,o,t);o+=4;wl(h0i,o,0x13);o+=4;wl(h0i,o,2);o+=4;
wl(h0i,o,P.length);o+=4;h0i.set(P,o);o+=P.length;wl(h0i,o,S.length);o+=4;h0i.set(S,o);o+=S.length;wl(h0i,o,0);o+=4;wl(h0i,o,X.length);o+=4;h0i.set(X,o);
const h0=b2b(h0i,64);h0i.fill(0);
const seg=m>>>2,q=m,mem=new Uint32Array(q*256),rB=new Uint32Array(256),zB=new Uint32Array(256),z0=new Uint32Array(256),aI=new Uint32Array(256),aT=new Uint32Array(256),aB=new Uint32Array(256),ii=new Uint8Array(72);
try{
ii.set(h0,0);wl(ii,68,0);
for(let col=0;col<2;col++){wl(ii,64,col);const bb=b2L(ii,1024),bs=col*256;for(let w=0;w<256;w++){const bp=w<<2;mem[bs+w]=(bb[bp]|(bb[bp+1]<<8)|(bb[bp+2]<<16)|(bb[bp+3]<<24))>>>0}bb.fill(0)}
for(let ps=0;ps<t;ps++){for(let sl=0;sl<4;sl++){
const di=ps===0&&sl<2;if(di){aI.fill(0);aI[0]=ps;aI[4]=sl;aI[6]=q;aI[8]=t;aI[10]=2}
const si=ps===0&&sl===0?2:0;
for(let idx=si;idx<seg;idx++){
const cc=sl*seg+idx,pc=cc===0?q-1:cc-1;let j1;
if(di){const pos=idx&127;if(pos===0||idx===si){aI[12]=(idx>>>7)+1;comp(aT,0,z0,0,aI,0,rB,zB,false);comp(aB,0,z0,0,aT,0,rB,zB,false)}j1=aB[pos<<1]}
else{j1=mem[pc*256]}
const ras=ps===0?(sl===0?idx-1:sl*seg+idx-1):(q-seg+idx-1);
const rel=ras-1-mh32(ras>>>0,mh32(j1,j1)),sp=(ps===0||sl===3)?0:(sl+1)*seg,rc=(sp+rel)%q;
comp(mem,cc*256,mem,pc*256,mem,rc*256,rB,zB,ps>0);
}}}
const cb=new Uint8Array(1024),lo=(q-1)*256;for(let w=0;w<256;w++)wl(cb,w<<2,mem[lo+w]);
const tag=b2L(cb,32);cb.fill(0);return tag;
}finally{mem.fill(0);rB.fill(0);zB.fill(0);aI.fill(0);aT.fill(0);aB.fill(0);ii.fill(0);h0.fill(0)}
};
})();\n`;

const OFFLINE_DUAL_CASCADE_SCRIPT = `const _dualBne2=(()=>{
const U=Uint8Array,U3=Uint32Array,B6=BigUint64Array,S=crypto.subtle,E=new TextEncoder(),r=(b,o)=>(b[o]|b[o+1]<<8|b[o+2]<<16|b[o+3]<<24)>>>0,w=(b,o,v)=>{b[o]=v;b[o+1]=v>>>8;b[o+2]=v>>>16;b[o+3]=v>>>24},rl=(v,n)=>(v<<n|v>>>32-n)>>>0,cat=(a,b)=>{const o=new U(a.length+b.length);o.set(a);o.set(b,a.length);return o},zr=(...a)=>a.forEach(x=>x.fill(0));
const qr=(s,a,b,c,d)=>{s[a]+=s[b];s[d]=rl(s[d]^s[a],16);s[c]+=s[d];s[b]=rl(s[b]^s[c],12);s[a]+=s[b];s[d]=rl(s[d]^s[a],8);s[c]+=s[d];s[b]=rl(s[b]^s[c],7)};
const rd=s=>{for(let i=0;i<10;i++){qr(s,0,4,8,12);qr(s,1,5,9,13);qr(s,2,6,10,14);qr(s,3,7,11,15);qr(s,0,5,10,15);qr(s,1,6,11,12);qr(s,2,7,8,13);qr(s,3,4,9,14)}};
const cs=(s,k)=>{s.set([0x61707865,0x3320646e,0x79622d32,0x6b206574]);for(let i=0;i<8;i++)s[4+i]=r(k,i<<2)};
const xch=(k,n,p)=>{const s=new U3(16),sk=new U(32),q=new U3(16),bk=new U(64),o=new U(p.length);cs(s,k);for(let i=0;i<4;i++)s[12+i]=r(n,i<<2);rd(s);for(let i=0;i<4;i++){w(sk,i<<2,s[i]);w(sk,16+(i<<2),s[12+i])}cs(q,sk);q[14]=r(n,16);q[15]=r(n,20);for(let c=1,j=0;j<p.length;j+=64,c++){q[12]=c;s.set(q);rd(s);for(let i=0;i<16;i++)w(bk,i<<2,s[i]+q[i]);for(let i=0,t=Math.min(64,p.length-j);i<t;i++)o[j+i]=p[j+i]^bk[i]}zr(s,sk,q,bk);return o};
const PI=[10,7,11,17,18,3,5,16,8,21,24,4,15,23,19,13,12,2,20,14,22,9,6,1],M=(1n<<64n)-1n,r6=(v,n)=>(v<<n|v>>64n-n)&M;
const kf=s=>{const c=new B6(5),t=new B6(5);let f=1;for(let z=0;z<24;z++){for(let i=0;i<5;i++)c[i]=s[i]^s[i+5]^s[i+10]^s[i+15]^s[i+20];for(let i=0;i<5;i++){const d=c[(i+4)%5]^r6(c[(i+1)%5],1n);for(let j=0;j<25;j+=5)s[i+j]^=d}let u=s[1];for(let i=0;i<24;i++){const j=PI[i],nx=s[j];s[j]=r6(u,BigInt((i+1)*(i+2)/2%64));u=nx}for(let j=0;j<25;j+=5){for(let i=0;i<5;i++)t[i]=s[j+i];for(let i=0;i<5;i++)s[j+i]=t[i]^(~t[(i+1)%5]&t[(i+2)%5])}let rc=0n;for(let j=0;j<7;j++){if(f&1)rc|=1n<<BigInt((1<<j)-1);f=(f<<1^(f&128?0x71:0))&255}s[0]^=rc}};
const s3=m=>{const s=new B6(25),sb=new U(s.buffer),b=new U(72);let p=0,xb=(a,o)=>{for(let i=0;i<72;i++)sb[i]^=a[o+i]};for(let o=0;o<m.length;){if(!p&&m.length-o>=72){xb(m,o);kf(s);o+=72}else{const t=Math.min(72-p,m.length-o);b.set(m.subarray(o,o+t),p);p+=t;o+=t;if(p===72){xb(b,0);kf(s);p=0}}}b.fill(0,p,72);b[p]^=6;b[71]^=128;xb(b,0);kf(s);return sb.slice(0,64)};
const dh=async(d,x)=>{const f=cat(E.encode(d),x),a=new U(await S.digest("SHA-512",f)),b=s3(f),o=new U(64);for(let i=0;i<64;i++)o[i]=a[i]^b[i];f.fill(0);return o};
const derive=async(d,s,ik,cm,eq,hp)=>{const m=cat(s,ik);ik.fill(0);const o=await dh(d+"/dual-v1:",m);m.fill(0);const c=cat(s,o),g=await dh(d+"/dual-cmt-v1:",c);c.fill(0);if(!eq(g.subarray(0,32),cm)){zr(o,g);throw new Error(hp?"Wrong password.":"Wrong code.")}const aead=await S.importKey("raw",o.subarray(0,32),"AES-GCM",false,["decrypt"]),xk=o.slice(32,64),xnp=g.slice(32,48);zr(o,g);return{aead,xk,xnp}};
return{xch,derive};
})();\n`;

export const OFFLINE_DECRYPTOR_SCRIPT = `(()=>{
const E=new TextEncoder(),D=new TextDecoder(),U=Uint8Array,N=n=>new U(n),S=crypto.subtle,B="0123456789ABCDEFGHJKMNPQRSTVWXYZ",d=document,$=i=>d.getElementById(i),R=d.documentElement,on=(e,v,f)=>e?.addEventListener(v,f),sb=(a,x,y)=>a.subarray(x,y),K=(r,a,u)=>S.importKey("raw",r,a,false,[u]),C=t=>d.createElement(t),H=(i,v)=>{$(i).hidden=!!v},T=(i,v)=>{$(i).textContent=v},dr=async(a,k,n)=>new U(await S.deriveBits(a,k,n)),A="AES-GCM",Z="SHA-256",O="application/octet-stream",F=m=>{throw new Error(m)};
const u32=(b,o)=>(b[o]<<24|b[o+1]<<16|b[o+2]<<8|b[o+3])>>>0,w32=(b,o,v)=>{b[o]=v>>>24;b[o+1]=v>>>16;b[o+2]=v>>>8;b[o+3]=v},w64=(b,o,v)=>{w32(b,o,v/4294967296|0);w32(b,o+4,v)};
const b64=s=>U.from(atob(s.replace(/\\s+/g,"")),c=>c.charCodeAt(0));
const pk=s=>{let c=s.trim().replace(/^[^#]*#/,"").replace(/^[kp]\\./,""),n=c.toUpperCase().replace(/[\\s-]+/g,"").replace(/O/g,"0").replace(/[IL]/g,"1");if(n.length===52&&/^[0-9A-HJKMNP-TV-Z]+$/.test(n)){const o=N(32);let a=0,b=0,k=0;for(const x of n){a=a<<5|B.indexOf(x);b+=5;if(b>=8){b-=8;if(k<32)o[k++]=a>>>b}}if(k===32&&!(a&(1<<b)-1))return o}const u=c.replace(/-/g,"+").replace(/_/g,"/");return b64(u+"=".repeat((4-u.length%4)%4))};
const eq=(a,b)=>a.length===b.length&&!a.reduce((x,v,i)=>x|(v^b[i]),0);
const fmt=n=>n<1024?n+" B":n<1048576?(n/1024).toFixed(1)+" KB":(n/1048576).toFixed(2)+" MB";
const sn=n=>{let s=(String(n||"").split(/[/\\\\]+/).filter(Boolean).pop()||"").replace(/[\\x00-\\x1f\\x7f-\\x9f\\u061c\\u200e\\u200f\\u202a-\\u202e\\u2066-\\u2069]/g,"").replace(/[:*?"<>|]/g,"_").replace(/^\\s+|[\\s.]+$/g,"").replace(/^\\.{2,}/,"");return!s||s==="."||s===".."?"file.bin":(/^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\\.|$)/i.test(s)?"_"+s:s).slice(0,180)};
const sm=t=>/^(text\\/(html|javascript)|image\\/svg|application\\/(xhtml|javascript))/i.test(t||"")?O:t||O;
async function dec(ct,sec){
if(ct.length<87||D.decode(sb(ct,0,4))!=="BNE2")F("Invalid");
const f=ct[4],pr=ct[5],cs=u32(ct,6),it=u32(ct,10);if((f&~15)||cs<1||cs>16777216)F("Bad hdr");
const hp=!!(f&1),io=!!(f&2),a2=!!(f&4),dl=!!(f&8),sa=sb(ct,14,30),np=sb(ct,30,34),cm=sb(ct,34,66);
let ik,dm;
if(io&&hp&&a2){if((pr!==1&&pr!==2)||it||typeof _a2Bne2!=="function")F("Bad A2");const pw=E.encode(sec);try{ik=_a2Bne2(pw,sa,pr)}finally{pw.fill(0)}dm="brave.new/bne2/offline-pass-a2"}
else if(io&&hp){if(pr||it<1e5||it>1e7)F("Bad KDF");ik=await dr({name:"PBKDF2",hash:Z,salt:sa,iterations:it},await K(E.encode(sec),"PBKDF2","deriveBits"),256);dm="brave.new/bne2/offline-pass"}
else if(io&&!a2){if(pr||it)F("Bad hdr");ik=pk(sec);if(ik.length!==32)F("Bad code");dm="brave.new/bne2/offline-key"}
else F("Bad flags");
let aead,xk,xnp;
if(dl)({aead,xk,xnp}=await _dualBne2.derive(dm,sa,ik,cm,eq,hp));
else{const hk=await K(ik,"HKDF","deriveBits");ik.fill(0);const okm=await dr({name:"HKDF",hash:Z,salt:sa,info:E.encode(dm)},hk,512);if(!eq(sb(okm,32,64),cm)){okm.fill(0);F(hp?"Wrong password.":"Wrong code.")}aead=await K(sb(okm,0,32),A,"decrypt");okm.fill(0)}
const hh=new U(await S.digest(Z,sb(ct,0,66))),ps=[];let o=66,i=0,tot=0;
try{for(;;){if(o+5>ct.length)F("Trunc");const l=u32(ct,o),fn=ct[o+4];o+=5;if(l>cs||fn>1||o+l+16>ct.length)F("Corrupt");const iv=N(12),ad=N(45);iv.set(np);w64(iv,4,i);ad.set(hh);w64(ad,32,i);ad[40]=fn;w32(ad,41,l);let pt=new U(await S.decrypt({name:A,iv,additionalData:ad},aead,sb(ct,o,o+l+16)));if(xk){const xn=N(24);xn.set(xnp);w64(xn,16,i);const u=_dualBne2.xch(xk,xn,pt);pt.fill(0);pt=u}o+=l+16;ps.push(pt);tot+=pt.length;i++;if(fn===1){if(o!==ct.length)F("Trail");break}}}finally{xk?.fill(0);xnp?.fill(0)}
const bf=N(tot);let p=0;for(const x of ps){bf.set(x,p);p+=x.length}
const rl=u32(bf,0);if(rl<8||4+rl>bf.length)F("Bad env");for(let k=4+rl;k<bf.length;k++)if(bf[k])F("Bad pad");
const rw=sb(bf,4,4+rl);if(D.decode(sb(rw,0,4))!=="BNP2")F("Bad pay");
const ml=u32(rw,4);if(8+ml>rw.length)F("Bad meta");const mt=JSON.parse(D.decode(sb(rw,8,8+ml)));if(mt?.v!==2||!Array.isArray(mt.files))F("Bad ver");
let fo=8+ml;const fs=[];for(const x of mt.files){const sz=+x.size;if(!Number.isSafeInteger(sz)||sz<0||fo+sz>rw.length)F("Bad file");fs.push({name:sn(x.name),type:String(x.type||O),bytes:rw.slice(fo,fo+sz)});fo+=sz}
if(fo!==rw.length)F("Trail");bf.fill(0);return{note:typeof mt.note==="string"?mt.note:"",files:fs,signed:!!mt.auth};
}
let uf=[],usr=0;const th=t=>{if(R?.dataset)R.dataset.t=t;$("thm")?.setAttribute("aria-pressed",String(t==="d"))};
on($("thm"),"click",()=>{usr=1;th(R?.dataset?.t==="l"?"d":"l")});
on($("form"),"submit",async e=>{
e.preventDefault();const bt=$("btn"),sc=$("sec");H("err",1);
if(!sc.value.trim()){T("err","Enter password or code.");H("err",0);return}
bt.disabled=1;bt.textContent="Unlocking...";
try{const ct=b64($("payload").textContent),out=await dec(ct,sc.value);ct.fill(0);uf=out.files;H("lock",1);H("out",0);if(out.signed)H("auth-info",0);if(!usr)th("l");if(out.note){T("note",out.note);H("note-wrap",0)}if(out.files.length){H("files-wrap",0);T("files","");for(const f of out.files){const li=C("li"),s=C("span"),b=C("button");s.textContent=f.name+" ("+fmt(f.bytes.length)+")";b.type="button";b.textContent="Download";on(b,"click",()=>{const u=URL.createObjectURL(new Blob([f.bytes],{type:sm(f.type)})),a=C("a");a.href=u;a.download=sn(f.name);d.body.appendChild(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(u),4e3)});li.append(s,b);$("files").append(li)}}sc.value=""}
catch(x){T("err",x.message||"Could not unlock.");H("err",0)}
finally{bt.disabled=0;bt.textContent="Unlock"}
});
on($("copy"),"click",()=>{navigator.clipboard?.writeText($("note").textContent);T("copy","Copied");setTimeout(()=>T("copy","Copy text"),1400)});
on($("wipe"),"click",()=>{uf.forEach(f=>f.bytes.fill(0));uf=[];T("note","");T("files","");["out","note-wrap","files-wrap"].forEach(i=>H(i,1));H("lock",0);if(!usr)th("d")});
})();`;

const BOTANICAL_BG = `<svg class="g" viewBox="0 0 900 600" preserveAspectRatio="xMidYMid slice" fill="none" stroke="currentColor" stroke-linecap="round"><defs><g id="p"><path d="M0 0V-80m0 0-20-24m20 24-7-32m7 32 10-32m-10 32 22-22"/><ellipse cy="8" rx="2.3" ry="7" fill="currentColor"/></g></defs><use href="#p" transform="translate(95,180)rotate(-18)" opacity=".2"/><use href="#p" transform="translate(175,510)rotate(-26)" opacity=".15"/><use href="#p" transform="translate(790,190)rotate(24)" opacity=".22"/><use href="#p" transform="translate(745,505)rotate(36)" opacity=".15"/></svg>`;

export function buildOfflineHtml(ciphertextBytes, { hasPassphrase = false, sealHex = "" } = {}) {
  const bytes = ciphertextBytes instanceof Uint8Array ? ciphertextBytes : new Uint8Array(ciphertextBytes);
  const b64 = bytesToBase64(bytes);
  const usesArgon2id = bytes.byteLength >= 6 && (bytes[4] & 4) !== 0;
  const usesDualCascade = bytes.byteLength >= 6 && (bytes[4] & 8) !== 0;
  const cleanHex = /^[0-9a-f]{64}$/i.test(String(sealHex || "")) ? String(sealHex).toUpperCase() : "";
  const fallbackHex = bytes.byteLength >= 38
    ? Array.from(bytes.subarray(34, 38), (b) => b.toString(16).padStart(2, "0")).join("").toUpperCase()
    : "00000000";
  const sealTag = cleanHex
    ? `SEAL #${cleanHex.slice(0, 4)}·${cleanHex.slice(4, 8)}`
    : `SEAL #${fallbackHex.slice(0, 4)}·${fallbackHex.slice(4, 8)}`;
  const promptLabel = hasPassphrase ? "Password" : "Unlock code or link";
  const promptPlaceholder = hasPassphrase ? "Enter password" : "Paste unlock code or link";
  const inputType = hasPassphrase ? "password" : "text";
  const modeNote = hasPassphrase
    ? "Opens offline with the sender's password."
    : "Opens offline. Key is never stored here.";

  return `<!doctype html><html lang="en" data-t="d"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src 'none';style-src 'unsafe-inline';script-src 'unsafe-inline';img-src data:;connect-src 'none'"><title>brave.new · offline</title><style>:root{--g:#ECECEA;--s:#FCFCFAe0;--w:#E8E8E58f;--l:#0B0B0A24;--t:#0B0B0A;--m:#52524F;--v:#1A5C4B;--e:#9A2E22}[data-t="d"]{--g:#070707;--s:#101010d6;--w:#FFF1;--l:#F0F0EC26;--t:#F0F0EC;--m:#9C9C97;--v:#76BFA7;--e:#E27A6C}*{box-sizing:border-box}[hidden]{display:none!important}body{margin:0;min-height:100svh;display:flex;flex-direction:column;padding:16px 4vw;background:var(--g);color:var(--t);font:15px/1.5 -apple-system,sans-serif}.g{position:fixed;inset:0;width:100%;height:100%;pointer-events:none}header,main{position:relative;z-index:1;margin:0 auto}header{width:min(1040px,100%);height:40px}header,.h,.z,li,.r{display:flex;align-items:center}header,.z,li{justify-content:space-between}.r{gap:8px;font-weight:500}#thm,.e{display:grid;place-items:center;flex:none}#thm{width:40px;height:40px;padding:0;border:0;background:0;color:var(--t);opacity:.8}[data-t="d"] #thm svg{transform:rotate(180deg)}main{margin:auto;width:min(484px,100%);background:var(--s);border:1px solid var(--l);border-radius:14px;box-shadow:0 20px 56px #0006;backdrop-filter:blur(16px);overflow:hidden}.d{padding:22px;display:grid;gap:12px}.h{gap:12px}.e,input,pre,li{background:var(--w);border:1px solid var(--l);border-radius:10px}.e{width:38px;height:38px}h1,p,pre,ul{margin:0}h1{font-size:21px;font-weight:400;letter-spacing:-.025em}p{color:var(--m);font-size:13.5px}form,ul{display:grid;gap:8px}label{font-size:12.5px;font-weight:500}input,button{height:44px;border-radius:10px}input{width:100%;padding:0 12px;color:var(--t);font:14px monospace;outline:0}input:focus{border-color:var(--v)}:is(input,button):focus-visible{outline:1.5px solid var(--v);outline-offset:2px}button{padding:0 16px;border:0;background:var(--t);color:var(--g);font:500 13.5px/1 sans-serif;cursor:pointer}.q{background:0;color:var(--t);border:1px solid var(--l)}.a{display:flex;flex-wrap:wrap;gap:8px;margin-top:10px}.x{color:var(--e);font-size:13px;font-weight:500}pre,li{word-break:break-word}pre{padding:12px;white-space:pre-wrap;max-height:52vh;overflow:auto}ul{list-style:none;padding:0}li{gap:10px;padding:8px 12px;font-size:13px}li button{height:34px;padding:0 12px;font-size:12px}.z{padding:8px 22px;border-top:1px solid var(--l);background:var(--w);font-size:11.5px;color:var(--m)}@media(max-width:480px){.d{padding:18px}.z{padding:8px 18px}input{font-size:16px}}@media(prefers-contrast:more){main,input,pre,li{border:1.5px solid var(--t);backdrop-filter:none}.g{display:none}}@media print{.g,header,.z,button{display:none!important}body,main,pre,li{background:#FFF;color:#000;box-shadow:none;border-color:#000}}</style></head><body>${BOTANICAL_BG}<header><span class="r"><svg viewBox="0 0 16 16" width="14" height="14" fill="none" stroke="currentColor"><circle cx="8" cy="8" r="6" stroke-width="1.2"/><circle cx="8" cy="8" r="2.2" fill="currentColor" stroke="none"/></svg>brave.new · offline</span><button type="button" id="thm" aria-label="Toggle theme" aria-pressed="true"><svg viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor"><circle cx="8" cy="8" r="6" stroke-width="1.3"/><path d="M8 2a6 6 0 0 1 0 12Z" fill="currentColor" stroke="none"/></svg></button></header><main data-brave-offline-vault="bne2" data-brave-has-passphrase="${hasPassphrase}" data-brave-dual-cascade="${usesDualCascade}" data-brave-argon2id="${usesArgon2id}" data-brave-seal="${sealTag}"><section id="lock" class="d"><div class="h"><span class="e"><svg viewBox="0 0 32 32" width="24" height="24" fill="none" stroke="currentColor" stroke-linecap="round"><circle cx="16" cy="16" r="14" stroke-width=".8" opacity=".6"/><path d="M16 12V4m0 16v8m-4-12H4m16 0h8M13 13 8 8m11 11 5 5m0-11-5-5m-6 11-5 5" stroke-width=".85" opacity=".8"/><circle cx="16" cy="16" r="3.4" stroke-width=".8" opacity=".55"/><circle cx="16" cy="16" r="1.7" fill="var(--v)" stroke="none"/></svg></span><h1>Private offline file.</h1></div><p>${modeNote}</p><form id="form"><label for="sec">${promptLabel}</label><input id="sec" type="${inputType}" placeholder="${promptPlaceholder}" autocomplete="off" autofocus><button id="btn" type="submit">Unlock</button></form><p id="err" class="x" role="alert" hidden></p></section><section id="out" class="d" hidden><div class="h"><h1>Unlocked.</h1></div><p id="auth-info" hidden>This reader opened the file without checking the sender's signature. Use the full offline app to verify it.</p><div id="note-wrap" hidden><pre id="note"></pre><div class="a"><button id="copy" type="button">Copy text</button><button id="wipe" type="button" class="q">Lock &amp; clear</button></div></div><div id="files-wrap" hidden><ul id="files"></ul></div></section><div class="z"><span>Encrypted locally · Zero network</span><span>Offline</span></div></main><script id="payload" type="text/plain">${b64}</script><script>${usesArgon2id ? OFFLINE_ARGON2ID_SCRIPT : ""}${usesDualCascade ? OFFLINE_DUAL_CASCADE_SCRIPT : ""}${OFFLINE_DECRYPTOR_SCRIPT}</script></body></html>`;
}

export function extractOfflinePayloadFromHtml(html) {
  const m = /<script id="payload" type="text\/plain">([A-Za-z0-9+/=\s]+)<\/script>/.exec(html);
  if (!m) throw new Error("Offline payload block not found");
  const clean = m[1].replace(/\s+/g, "");
  const bin = atob(clean);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
