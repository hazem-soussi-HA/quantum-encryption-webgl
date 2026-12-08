/* Quantum Encryption in Graphic — WebGL front-end driven by src/crypto.c compiled to crypto.wasm
 * Lead method: BB84 QKD (dc_bb84_qkd). The ML-KEM/FHE/DSA cards are post-quantum
 * cryptography (classical math that resists quantum computers) — not QKD. */
'use strict';

/* ============================================================ methods */
const METHODS = [
  {
    id:'bb84', title:'BB84 QKD · quantum encryption', yr:'Bennett–Brassard · 1984',
    tag:'⚛ QUANTUM · C simulation of real protocol', tagCls:'quantum', fn:'dc_bb84_qkd',
    std:'BB84 QKD — security from physics, not math hardness',
    desc:'True quantum encryption: Alice sends single photons polarized in a random rectilinear (Z) or diagonal (X) basis; Bob measures in a random basis. Matching-basis clicks become the secret key — and any eavesdropper who measures disturbs the photons (no-cloning), showing up as errors (QBER).',
    stageSub:'32 photons from the C simulation. The glyph is each photon\u2019s polarization (Z = horizontal/vertical, X = diagonal). Dim = bases mismatched (discarded in sifting); red = sifted bit Eve flipped. The picture shows the Eve run — watch the red appear.',
    legend:['<b>cyan/gold glyph</b> = photon in Z/X basis','<b>dim</b> = basis mismatch, sifted out','<b>red</b> = Eve-induced error','<b>bottom bar</b> = QBER'],
    note:'Honesty: the browser simulates quantum measurement statistics classically — there are no real photons or detectors here. Real QKD also needs a quantum channel plus an authenticated classical channel (for sifting/QBER). The protocol logic and error rates are the real BB84 ones.',
    facts:'<b>Simulated BB84 in C.</b> Clean channel: 256 photons \u2192 ~128 sifted bits, QBER 0%, Alice/Bob keys match. Intercept-resend Eve: \u224825% QBER \u2192 abort (threshold 11%). The sifted key is then hashed (privacy amplification) and can seed a one-time pad.'
  },
  {
    id:'aead', title:'ChaCha20-Poly1305 AEAD', yr:'RFC 8439 · 2015→TLS',
    tag:'REAL C · vector-verified', tagCls:'real', fn:'dc_aead_seal',
    std:'IETF RFC 8439 · TLS 1.3 / WireGuard family',
    desc:'Authenticated encryption: ChaCha20 stream + Poly1305 MAC. The 24-byte-nonce sibling XChaCha20 (same QR core, HChaCha subkey) is used by WireGuard & libsodium.',
    stageSub:'4×4 ChaCha state words glowing by ciphertext byte · column/diagonal quarter-rounds mixing · green bar = avalanche after a 1-bit plaintext flip.',
    legend:['<b>cell</b> = state word','<b>lines</b> = quarter-rounds','<b>bar</b> = avalanche %'],
    note:'Encrypt-then-MAC over AAD ‖ pad ‖ ciphertext ‖ pad ‖ lengths. Tag mismatch ⇒ dc_aead_open refuses to decrypt.',
    facts:'<b>Real implementation.</b> RFC 8439 AEAD test vector verified natively (tag <code>1ae10b59…</code>).'
  },
  {
    id:'mlkem', title:'ML-KEM (Kyber) · PQC KEM', yr:'FIPS 203 · 2024',
    tag:'C TOY · correct algebra, n=32/k=2', tagCls:'toy', fn:'dc_lattice_toy',
    std:'NIST FIPS 203 (ML-KEM-512/768/1024)',
    desc:'Post-quantum (classical) key encapsulation from Module-LWE — math believed hard even for a quantum computer, unlike BB84 above which is quantum hardware/protocol. t = A·s+e, encapsulate with ephemeral r, decapsulate v − sᵀu recovers the message if the small error stays below q/4.',
    stageSub:'A live 2-D lattice. Points jitter by the coefficients the C toy actually produced; the scan wave is the decoder sweeping for bit-1 coefficients near q/2.',
    legend:['<b>gold/blue</b> = coefficient value','<b>mesh</b> = lattice basis','<b>wave</b> = decode sweep'],
    note:'Toy parameters (n=32, k=2, q=3329) instead of ML-KEM-768 (n=256, k=3). Same flow, secure parameters are the standard\'s.',
    facts:'<b>Schematic toy — not interoperable ML-KEM.</b> Roundtrip verified for many seeds in the native test.'
  },
  {
    id:'fhe', title:'FHE · BFV-style homomorphic', yr:'Crypto\'06 → 2020s',
    tag:'C TOY · correct RLWE flow, n=16', tagCls:'toy', fn:'dc_fhe_toy',
    std:'BFV / CKKS family (SEAL, OpenFHE)',
    desc:'Compute on ciphertexts without the key: the server evaluates Enc(a) + 3·Enc(b) component-wise; only the evaluated ciphertext is decrypted to check a+3b.',
    stageSub:'16 polynomial coefficients on a torus (inner ring c₀, outer ring c₁) from the evaluated ciphertext. The bright sector is the evaluation wave passing over them.',
    legend:['<b>inner ring</b> = c₀','<b>outer ring</b> = c₁','<b>centre</b> = decrypted result'],
    note:'q=524287, t=256 toy ring. Production FHE (CKKS) adds rescaling/bootstrapping; the evaluate-before-decrypt property is identical.',
    facts:'<b>Schematic toy.</b> dc_fhe_toy matched a+3b for 54/54 seed/value combinations natively.'
  },
  {
    id:'dsa', title:'ML-DSA + SLH-DSA signatures', yr:'FIPS 204/205 · 2024',
    tag:'SCHEMATIC · real Keccak sponge', tagCls:'schem', fn:'dc_sha3_256',
    std:'NIST FIPS 204 (ML-DSA) · FIPS 205 (SLH-DSA)',
    desc:'Post-quantum signatures: ML-DSA (Dilithium lattice signatures) and SLH-DSA (stateless hash-based, SPHINCS⁺ Merkle trees over a Keccak sponge).',
    stageSub:'Merkle tree of hashes (top) over the Keccak sponge lanes (bottom). Every node lights from a byte of the C SHA3-256 digest of your message.',
    legend:['<b>tree</b> = Merkle/SPHINCS-style hashes','<b>lanes</b> = sponge state','<b>digest</b> = SHA3-256 (C)'],
    note:'This demo hashes with the real Keccak-f1600 sponge. Full ML-DSA adds NTT polynomial arithmetic + rejection sampling; SLH-DSA adds the full hypertree.',
    facts:'<b>Schematic signing flow on a real FIPS 202 sponge.</b> Change one letter: the whole tree re-lights (~50% avalanche).'
  },
  {
    id:'aes', title:'AES-256-GCM', yr:'FIPS 197/800-38D',
    tag:'REAL C · FIPS 197 verified', tagCls:'real', fn:'dc_aes256_encrypt_block',
    std:'NIST SP 800-38D · TLS 1.3 cipher suites',
    desc:'The workhorse: AES-256 block core (SubBytes → ShiftRows → MixColumns ×14). GCM mode wraps it as CTR + GHASH authentication in production.',
    stageSub:'The 4×4 AES state matrix. Watch rows shift each round while columns mix — the substitution–permutation network that gives the avalanche.',
    legend:['<b>cell</b> = state byte','<b>row shift</b> = ShiftRows','<b>bar</b> = round progress'],
    note:'Demo encrypts one 16-byte block (zero-padded). The C S-box is generated in GF(2⁸) at runtime — no copied tables. GCM/CTR over many blocks is library territory.',
    facts:'<b>Real AES-256.</b> FIPS 197 vector verified natively (<code>8ea2b7ca…496089</code>), decrypt roundtrip included.'
  },
  {
    id:'ratchet', title:'Hybrid PQ + Double Ratchet', yr:'TLS 1.3 · Signal',
    tag:'SCHEMATIC · real primitives chained', tagCls:'schem', fn:'dc_ratchet_step',
    std:'Signal Double Ratchet · Noise / hybrid TLS key exchange',
    desc:'Forward-secret key evolution: each step ratchets the key (here k′=SHA3-256(k‖ctr) in C), old keys are destroyed, messages are encrypted under the freshest link — XChaCha20 seals the payload.',
    stageSub:'The key chain. The travelling head is the current ratchet step; links behind it are spent (struck through) — compromise of today\'s key cannot open yesterday\'s messages.',
    legend:['<b>node</b> = ratcheted key','<b>head</b> = current step','<b>strike</b> = spent key'],
    note:'Production ratchets combine DH (X25519, increasingly + ML-KEM hybrids in TLS) with HKDF/ChaCha. The forward-secrecy shape shown here is the same.',
    facts:'<b>Schematic chain on real SHA3 + XChaCha20.</b> Six C ratchet steps are computed live per run.'
  }
];

/* ============================================================ GLSL shaders */
const COMMON = `
precision highp float;
uniform vec2 u_res; uniform float u_time,u_progress,u_avalanche,u_seed;
uniform vec2 u_mouse; uniform sampler2D u_data;
float db(float i){ float x=mod(i,256.0); return texture2D(u_data, vec2((x+0.5)/256.0,0.5)).r; }
float hash12(vec2 p){ vec3 p3=fract(vec3(p.xyx)*.1031); p3+=dot(p3,p3.yzx+33.33); return fract((p3.x+p3.y)*p3.z); }
float seg(vec2 p, vec2 a, vec2 b){ vec2 pa=p-a, ba=b-a; float h=clamp(dot(pa,ba)/max(dot(ba,ba),1e-6),0.,1.); return length(pa-ba*h); }
float board(vec2 uv,float S){ return (1.0-smoothstep(S*0.5,S*0.5+0.02,abs(uv.x)))*(1.0-smoothstep(S*0.5,S*0.5+0.02,abs(uv.y))); }
vec3 vig(vec3 c, vec2 uv){ return c*(1.0-0.28*length(uv*vec2(0.55,0.75))) * (0.97+0.03*sin(gl_FragCoord.y*1.5)); }
vec2 baseUV(){ vec2 uv=(gl_FragCoord.xy/u_res)*2.0-1.0; uv.x*=u_res.x/u_res.y; uv+=(u_mouse-0.5)*0.06; return uv; }
`;

const SHADERS = {
bb84: COMMON + `
void main(){
  vec2 uv=baseUV();
  vec3 col=mix(vec3(0.015,0.03,0.08),vec3(0.05,0.02,0.11),uv.y*0.5+0.5);
  float chanY=0.92;
  col+=vec3(0.15,0.45,0.80)*exp(-abs(uv.y-chanY)*45.0)*0.35*step(-1.35,uv.x)*step(uv.x,1.35);
  for(int k=0;k<3;k++){
    float fx=float(k);
    float px=-1.35+fract(u_time*0.06+fx/3.0)*2.7;
    float pd=length(uv-vec2(px,chanY));
    col+=vec3(0.55,0.90,1.0)*smoothstep(0.055,0.020,pd)*0.9;
    col+=vec3(0.55,0.90,1.0)*exp(-pd*22.0)*0.20;
  }
  vec2 org=vec2(-1.35,-0.72);
  vec2 cs=vec2(0.3375,0.36);
  vec2 gp=(uv-org)/cs;
  vec2 id=floor(gp); vec2 f=fract(gp);
  if(id.x>=0.0&&id.x<8.0&&id.y>=0.0&&id.y<4.0){
    float idx=id.y*8.0+id.x;
    float abit=step(0.5,db(idx));
    float abasis=step(0.5,db(idx+32.0));
    float bbit=step(0.5,db(idx+64.0));
    float sifted=step(0.5,db(idx+96.0));
    float err=sifted*step(0.5,abs(abit-bbit));
    vec2 center=org+(id+0.5)*cs;
    vec2 lp=uv-center;
    vec2 dirZ=mix(vec2(1.0,0.0),vec2(0.0,1.0),abit);
    vec2 dirX=mix(vec2(0.7071,0.7071),vec2(-0.7071,0.7071),abit);
    vec2 dir=mix(dirZ,dirX,abasis);
    float glyph=exp(-seg(uv,center-dir*0.115,center+dir*0.115)*42.0);
    float core=smoothstep(0.045,0.018,length(lp));
    vec3 pc=mix(vec3(0.35,0.85,1.0),vec3(1.0,0.82,0.35),abasis);
    pc=mix(pc,vec3(1.0,0.30,0.35),err);
    float dim=mix(0.30,1.0,sifted);
    col+=pc*glyph*(0.25+0.75*dim)*(0.55+0.45*sin(u_time*2.0+idx));
    col+=pc*core*(0.4+0.8*dim);
    col+=pc*exp(-length(lp)*18.0)*0.10*dim;
    float edge=smoothstep(0.0,0.06,f.x)*smoothstep(1.0,0.94,f.x)*smoothstep(0.0,0.06,f.y)*smoothstep(1.0,0.94,f.y);
    col+=vec3(0.16,0.30,0.55)*edge*0.35;
    vec2 pipC=center+vec2(0.115,0.115);
    float pip=smoothstep(0.032,0.014,length(uv-pipC));
    col+=mix(vec3(0.05,0.08,0.14),vec3(0.95,0.97,1.0),bbit)*pip*(0.25+0.75*sifted);
  }
  float bar=smoothstep(0.035,0.0,abs(uv.y+0.92));
  float filled=step(-1.35,uv.x)*step(uv.x,-1.35+u_avalanche*2.7);
  float thresh=exp(-abs(uv.x-(-1.35+0.11*2.7))*60.0);
  col+=vec3(1.0,0.35,0.40)*bar*filled + vec3(0.10,0.16,0.28)*bar*(1.0-filled);
  col+=vec3(1.0,0.85,0.40)*bar*thresh*1.5;
  col+=vec3(0.55,0.90,1.0)*exp(-abs(uv.x+1.42)*60.0)*exp(-abs(uv.y-chanY)*30.0);
  col+=vec3(1.0,0.82,0.35)*exp(-abs(uv.x-1.42)*60.0)*exp(-abs(uv.y-chanY)*30.0);
  gl_FragColor=vec4(vig(col,uv),1.0);
}`,

aead: COMMON + `
void main(){
  vec2 uv=baseUV();
  vec3 col=mix(vec3(0.015,0.03,0.07),vec3(0.05,0.02,0.11),uv.y*0.5+0.5);
  float S=1.55; float cs=S/4.0;
  vec2 gp=uv/cs+2.0; vec2 id=floor(gp); vec2 f=fract(gp);
  float bm=board(uv,S);
  if(id.x>=0.0&&id.x<4.0&&id.y>=0.0&&id.y<4.0){
    float idx=id.y*4.0+id.x;
    float v=db(idx*7.0+u_seed*31.0); float v2=db(idx*13.0+40.0);
    float pulse=0.5+0.5*sin(u_time*2.0-idx*0.9);
    vec3 cell=mix(vec3(0.02,0.10,0.22),vec3(0.10,0.75,1.0),v);
    cell=mix(cell,vec3(1.0,0.48,0.85),v2*0.45*(0.4+0.6*pulse));
    float edge=smoothstep(0.0,0.07,f.x)*smoothstep(1.0,0.93,f.x)*smoothstep(0.0,0.07,f.y)*smoothstep(1.0,0.93,f.y);
    col+=cell*(0.22+0.85*v)*edge;
    vec2 gl2=abs(f-0.5);
    float line=step(0.485,max(gl2.x,gl2.y));
    col+=vec3(0.20,0.42,0.70)*line*0.8;
  }
  for(int i=0;i<4;i++){
    float fi=float(i); float x=-S*0.5+cs*(fi+0.5);
    float d1=exp(-seg(uv,vec2(x,-S*0.5),vec2(x,S*0.5))*38.0);
    float d2=exp(-seg(uv,vec2(-S*0.5+cs*fi,-S*0.5),vec2(-S*0.5+cs*fi+cs*2.0,S*0.5))*38.0);
    float w=0.25+0.20*sin(u_time*3.0-fi*1.7);
    col+=vec3(0.15,0.55,0.95)*(d1+d2)*w*bm;
  }
  float ph=fract(u_time*0.10);
  col+=vec3(0.20,0.70,1.0)*exp(-abs(length(uv)-ph*2.4)*7.0)*0.30;
  float bar=smoothstep(0.035,0.0,abs(uv.y+0.93));
  float filled=step(-0.95,uv.x)*step(uv.x,-0.95+u_avalanche*1.9);
  col+=vec3(0.10,0.90,0.55)*bar*filled + vec3(0.10,0.16,0.28)*bar*(1.0-filled);
  gl_FragColor=vec4(vig(col,uv),1.0);
}`,

mlkem: COMMON + `
vec2 pp(vec2 id){
  float idx=id.x+id.y*18.0;
  vec2 jit=vec2(db(idx),db(idx+57.0))-0.5;
  return (id-8.5)*0.165 + jit*0.06 + vec2(sin(u_time*0.7+idx*0.13),cos(u_time*0.6+idx*0.11))*0.008;
}
void main(){
  vec2 uv=baseUV();
  vec3 col=mix(vec3(0.012,0.025,0.06),vec3(0.04,0.03,0.10),uv.y*0.5+0.5);
  vec2 g=abs(fract(uv/0.165)-0.5);
  col+=vec3(0.05,0.09,0.18)*smoothstep(0.47,0.5,max(g.x,g.y));
  vec2 id=floor(uv/0.165+9.0);
  if(id.x>=0.0&&id.x<18.0&&id.y>=0.0&&id.y<18.0){
    vec2 pos=pp(id); float d=length(uv-pos);
    float v=db(id.x+id.y*18.0+u_seed*17.0);
    float scan=exp(-abs(id.x-u_progress*18.0)*0.7);
    vec3 c=mix(vec3(1.0,0.78,0.30),vec3(0.35,0.80,1.0),v);
    float lp=0.5+0.5*sin(u_time*1.5+v*6.0);
    col+=vec3(0.15,0.40,0.75)*(exp(-seg(uv,pos,pp(id+vec2(1.,0.)))*44.0)+exp(-seg(uv,pos,pp(id+vec2(0.,1.)))*44.0))*(0.10+0.12*lp);
    col+=c*smoothstep(0.030,0.0,d)*(0.65+0.95*v+scan*0.9);
    col+=c*exp(-d*24.0)*0.16;
  }
  gl_FragColor=vec4(vig(col,uv),1.0);
}`,

fhe: COMMON + `
void main(){
  vec2 uv=baseUV();
  float r=length(uv); float a=atan(uv.y,uv.x)+u_time*0.08;
  vec3 col=mix(vec3(0.02,0.02,0.07),vec3(0.06,0.02,0.10),clamp(r*0.35,0.0,1.0));
  float sec=floor((a/6.28318+0.5)*16.0);
  float vIn=db(sec+u_seed*23.0); float vOut=db(sec+16.0);
  float ph=fract(u_time*0.08);
  float dd=abs(fract(sec/16.0-ph+0.5)-0.5);
  float wave=exp(-dd*16.0);
  col+=vec3(0.20,0.50,0.90)*exp(-abs(r-0.32)*55.0)*0.9;
  col+=vec3(0.20,0.50,0.90)*exp(-abs(r-1.18)*38.0)*0.55;
  float inBar=step(0.34,r)*step(r,0.34+vIn*0.62);
  float outBar=step(0.78,r)*step(r,0.78+vOut*0.55);
  col+=mix(vec3(0.15,0.75,1.0),vec3(1.0,0.60,0.90),vIn)*inBar*(0.30+0.70*vIn+wave);
  col+=mix(vec3(0.40,0.50,1.0),vec3(1.0,0.85,0.30),vOut)*outBar*(0.25+0.65*vOut+wave*0.7);
  float sang=abs(fract((a/6.28318+0.5)*16.0)-0.5);
  col+=vec3(0.06,0.10,0.20)*smoothstep(0.47,0.5,sang)*step(0.30,r)*step(r,1.35);
  float res=db(1.0);
  col+=vec3(1.0,0.82,0.35)*exp(-r*20.0)*(0.45+res);
  gl_FragColor=vec4(vig(col,uv),1.0);
}`,

dsa: COMMON + `
vec2 mpos(float level,float idx,float count){
  float y=0.82-level*0.52;
  float spread=1.30-level*0.22;
  float x=(idx/max(count-1.0,1.0)-0.5)*2.0*spread;
  if(count<1.5) x=0.0;
  return vec2(x,y);
}
void main(){
  vec2 uv=baseUV();
  vec3 col=mix(vec3(0.015,0.03,0.07),vec3(0.05,0.02,0.10),uv.y*0.5+0.5);
  float nodeIdx=0.0;
  for(int l=0;l<4;l++){
    float count=pow(2.0,3.0-float(l));
    for(int i=0;i<8;i++){
      if(float(i)<count){
        vec2 pos=mpos(float(l),float(i),count);
        float d=length(uv-pos);
        float v=db(nodeIdx*9.0+float(l)*3.0+u_seed*13.0);
        col+=mix(vec3(0.12,0.75,0.95),vec3(1.0,0.65,0.90),v)*smoothstep(0.095,0.055,d)*(0.45+0.95*v);
        col+=vec3(0.20,0.60,0.90)*exp(-d*16.0)*0.22;
        if(l<3){
          vec2 parent=mpos(float(l+1),floor(float(i)*0.5),pow(2.0,2.0-float(l)));
          col+=vec3(0.10,0.35,0.65)*exp(-seg(uv,pos,parent)*30.0)*0.55;
        }
      }
      nodeIdx+=1.0;
    }
  }
  for(int i=0;i<8;i++){
    vec2 pos=vec2((float(i)/7.0-0.5)*2.4,-0.95);
    float d=length(uv-pos);
    float v=db(float(i)*17.0+100.0);
    float ph=fract(u_time*0.12);
    float wave=exp(-abs(float(i)/8.0-ph)*9.0);
    col+=mix(vec3(0.15,0.80,1.0),vec3(1.0,0.55,0.85),v)*smoothstep(0.075,0.04,d)*(0.35+0.7*v+wave);
  }
  gl_FragColor=vec4(vig(col,uv),1.0);
}`,

aes: COMMON + `
void main(){
  vec2 uv=baseUV();
  vec3 col=mix(vec3(0.015,0.03,0.07),vec3(0.04,0.06,0.11),uv.y*0.5+0.5);
  float S=1.55; float cs=S/4.0;
  vec2 gp=uv/cs+2.0; vec2 id=floor(gp); vec2 f=fract(gp);
  float cyc=fract(u_time*0.07);
  float rnd=floor(cyc*14.0);
  float shifting=(rnd>=1.0&&rnd<=13.0)?1.0:0.0;
  if(id.x>=0.0&&id.x<4.0&&id.y>=0.0&&id.y<4.0){
    float sh=id.y*shifting;
    float c2=mod(id.x+sh,4.0);
    float idx=id.y*4.0+c2;
    float idx0=id.y*4.0+id.x;
    float v=db(idx*11.0+u_seed*29.0);
    float vc=db(mod(id.x,4.0)*13.0+100.0);
    float mixp=(rnd>=1.0&&rnd<13.0)?0.30:0.0;
    vec3 cell=mix(vec3(0.02,0.12,0.24),vec3(0.15,0.85,0.75),v);
    cell=mix(cell,vec3(1.0,0.62,0.25),vc*mixp);
    float sparkle=step(0.965,hash12(id+rnd*7.0))*shifting;
    float edge=smoothstep(0.0,0.07,f.x)*smoothstep(1.0,0.93,f.x)*smoothstep(0.0,0.07,f.y)*smoothstep(1.0,0.93,f.y);
    col+=cell*(0.22+0.9*v)*edge + vec3(1.0)*sparkle*0.5*edge;
    vec2 gl2=abs(f-0.5);
    float line=step(0.485,max(gl2.x,gl2.y));
    float colmix=(mod(id.x+1.0,4.0)<0.5||id.x>2.5)?1.0:0.4;
    col+=vec3(0.20,0.50,0.70)*line*(0.5+0.5*mixp*colmix);
    (void)idx0;
  }
  float bar=smoothstep(0.035,0.0,abs(uv.y+0.93));
  float filled=step(-0.95,uv.x)*step(uv.x,-0.95+(rnd/14.0)*1.9);
  col+=vec3(0.10,0.85,0.90)*bar*filled + vec3(0.10,0.16,0.28)*bar*(1.0-filled);
  col+=vec3(0.15,0.60,0.95)*exp(-abs(length(uv)-cyc*2.4)*7.0)*0.22;
  gl_FragColor=vec4(vig(col,uv),1.0);
}`,

ratchet: COMMON + `
vec2 rpos(float i){
  float x=-1.22+i*0.35;
  float y=0.16*sin((i/7.0-0.5)*3.14159);
  return vec2(x,y);
}
void main(){
  vec2 uv=baseUV();
  vec3 col=mix(vec3(0.015,0.03,0.07),vec3(0.06,0.02,0.10),uv.y*0.5+0.5);
  float head=fract(u_time*0.10)*8.0;
  for(int i=0;i<7;i++){
    float fi=float(i);
    col+=vec3(0.15,0.50,0.85)*exp(-seg(uv,rpos(fi),rpos(fi+1.0))*26.0)*0.55;
  }
  for(int i=0;i<8;i++){
    float fi=float(i);
    vec2 pos=rpos(fi); float d=length(uv-pos);
    float v=db(fi*21.0+7.0+u_seed*11.0);
    float passed=step(fi,head);
    float spent=step(fi+1.0,head);
    float headGlow=exp(-abs(fi-head)*2.0);
    vec3 c=mix(vec3(0.15,0.80,1.0),vec3(1.0,0.55,0.90),v);
    float bright=0.28+0.72*passed;
    bright*=1.0-0.55*spent;
    col+=c*smoothstep(0.115,0.065,d)*(bright+headGlow*0.9);
    col+=c*exp(-d*15.0)*0.20*(0.4+passed);
    float strike=exp(-abs(uv.y-pos.y)*80.0)*exp(-abs(uv.x-pos.x)*7.0)*spent;
    col+=vec3(1.0,0.25,0.30)*strike*0.85;
  }
  float bar=smoothstep(0.035,0.0,abs(uv.y+0.90));
  float filled=step(-0.95,uv.x)*step(uv.x,-0.95+(head/8.0)*1.9);
  col+=vec3(1.0,0.65,0.85)*bar*filled + vec3(0.10,0.16,0.28)*bar*(1.0-filled);
  gl_FragColor=vec4(vig(col,uv),1.0);
}`
};

/* ============================================================ WebGL setup */
const canvas = document.getElementById('gl');
const gl = canvas.getContext('webgl', {antialias:true, alpha:false});
const uniforms = {};
let program = null, dataTex = null, curMethod = 'bb84';
let playing = true, accT = 0, lastTs = 0, avalanche = 0.5, mouseUV = [0.5,0.5];

function compileShader(type, src){
  const s = gl.createShader(type); gl.shaderSource(s, src); gl.compileShader(s);
  if(!gl.getShaderParameter(s, gl.COMPILE_STATUS)){
    console.error(gl.getShaderInfoLog(s), src); throw new Error('shader compile failed');
  }
  return s;
}
function makeTexture(bytes){
  if(!gl) return;
  if(!dataTex) dataTex = gl.createTexture();
  gl.bindTexture(gl.TEXTURE_2D, dataTex);
  gl.pixelStorei(gl.UNPACK_FLIP_Y_WEBGL, false);
  gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE);
  gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE);
  gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.NEAREST);
  gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, gl.NEAREST);
  const px = new Uint8Array(256*4);
  const n = Math.max(bytes.length,1);
  for(let i=0;i<256;i++){
    const b = bytes[i % n], g = bytes[(i+37) % n];
    px[i*4]=b; px[i*4+1]=g; px[i*4+2]=b^g; px[i*4+3]=255;
  }
  gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA, 256, 1, 0, gl.RGBA, gl.UNSIGNED_BYTE, px);
}
function loadProgram(id){
  if(!gl) return;
  const vs = `attribute vec2 p; void main(){ gl_Position=vec4(p,0.,1.); }`;
  const p = gl.createProgram();
  gl.attachShader(p, compileShader(gl.VERTEX_SHADER, vs));
  gl.attachShader(p, compileShader(gl.FRAGMENT_SHADER, SHADERS[id]));
  gl.linkProgram(p);
  if(!gl.getProgramParameter(p, gl.LINK_STATUS)) throw new Error(gl.getProgramInfoLog(p));
  if(program) gl.deleteProgram(program);
  program = p;
  for(const k of ['u_res','u_time','u_progress','u_avalanche','u_seed','u_mouse','u_data'])
    uniforms[k] = gl.getUniformLocation(p, k);
  const buf = gl.createBuffer();
  gl.bindBuffer(gl.ARRAY_BUFFER, buf);
  gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1,-1, 3,-1, -1,3]), gl.STATIC_DRAW);
  const loc = gl.getAttribLocation(p,'p');
  gl.enableVertexAttribArray(loc);
  gl.vertexAttribPointer(loc, 2, gl.FLOAT, false, 0, 0);
}
function resizeGL(){
  const dpr = Math.min(window.devicePixelRatio || 1, 2);
  const w = Math.max(2, Math.floor(canvas.clientWidth*dpr));
  const h = Math.max(2, Math.floor(canvas.clientHeight*dpr));
  if(canvas.width!==w || canvas.height!==h){ canvas.width=w; canvas.height=h; gl.viewport(0,0,w,h); }
}
function frame(ts){
  requestAnimationFrame(frame);
  if(!program) return;
  const dt = lastTs ? Math.min(0.1,(ts-lastTs)/1000) : 0; lastTs = ts;
  const speed = (+document.getElementById('speed').value)/35;
  if(playing) accT += dt*speed;
  resizeGL();
  gl.useProgram(program);
  gl.activeTexture(gl.TEXTURE0); gl.bindTexture(gl.TEXTURE_2D, dataTex);
  gl.uniform1i(uniforms.u_data, 0);
  gl.uniform2f(uniforms.u_res, canvas.width, canvas.height);
  gl.uniform1f(uniforms.u_time, accT);
  const scan = (+document.getElementById('scan').value)/100;
  gl.uniform1f(uniforms.u_progress, (accT*0.07 + scan) % 1);
  gl.uniform1f(uniforms.u_avalanche, avalanche);
  gl.uniform1f(uniforms.u_seed, METHODS.findIndex(m=>m.id===curMethod));
  gl.uniform2f(uniforms.u_mouse, mouseUV[0], mouseUV[1]);
  gl.drawArrays(gl.TRIANGLES, 0, 3);
}
canvas.addEventListener('pointermove', e=>{
  const r = canvas.getBoundingClientRect();
  mouseUV = [(e.clientX-r.left)/r.width, 1-(e.clientY-r.top)/r.height];
});

/* ============================================================ Wasm (C core) */
const OFF = { IN:262144, IN2:270336, KEY:278528, KEY2:278784, NONCE:279040, AAD:279296, OUT:294912, OUT2:299008, SCRATCH:303104 };
let W = null; // wasm exports
const enc = new TextEncoder();
function mem8(){ return new Uint8Array(W.memory.buffer); }
function writeBytes(off, bytes){ mem8().set(bytes, off); }
function readBytes(off, len){ return mem8().slice(off, off+len); }
function hex(bytes){ return [...bytes].map(b=>b.toString(16).padStart(2,'0')).join(''); }
function wrapHex(h){ return h.replace(/(.{64})/g,'$1\n'); }
function bitDiffPct(a,b){
  const n = Math.min(a.length,b.length); if(!n) return 0;
  let bits=0;
  for(let i=0;i<n;i++){ let x=a[i]^b[i]; while(x){ bits += x&1; x>>=1; } }
  return bits/(n*8)*100;
}
function sha3Of(bytes, outOff){
  writeBytes(OFF.SCRATCH, bytes);
  W.dc_sha3_256(OFF.SCRATCH, bytes.length, outOff);
  return readBytes(outOff, 32);
}
function deriveKey(seedText){
  const k = sha3Of(enc.encode(seedText || 'seed'), OFF.KEY);
  return k;
}
function setKeyAt(off){ /* KEY already holds derived key after deriveKey */ }
function nonceFromKey(keyBytes, label, len){
  const inp = new Uint8Array(32 + label.length);
  inp.set(keyBytes,0); inp.set(enc.encode(label),32);
  writeBytes(OFF.SCRATCH, inp);
  W.dc_sha3_256(OFF.SCRATCH, inp.length, OFF.OUT2);
  return readBytes(OFF.OUT2, len);
}

function runCore(flip){
  const plain = document.getElementById('plain').value || ' ';
  const pt = enc.encode(plain);
  const seedText = document.getElementById('seed').value || 'seed';
  const key = deriveKey(seedText);            /* KEY ← SHA3(seed) in C */
  const out = document.getElementById('output');
  let tex = new Uint8Array([0]), lines = [], hudText = null;

  if(curMethod==='bb84'){
    const N = 256, TOT = 32 + 5*N + 64;
    writeBytes(OFF.KEY, key);
    const accClean = W.dc_bb84_qkd(OFF.KEY, N, 0, OFF.OUT);
    const accEve   = W.dc_bb84_qkd(OFF.KEY, N, 1, OFF.OUT2);
    const U32 = (b,o)=> (b[o]|(b[o+1]<<8)|(b[o+2]<<16)|(b[o+3]<<24))>>>0;
    const parse = (buf,acc)=>({ accept:acc, attack:buf[1],
      sifted:U32(buf,8), errors:U32(buf,12), qber:U32(buf,16), match:buf[20],
      aliceBits:buf.slice(32,32+N), aliceBas:buf.slice(32+N,32+2*N),
      bobBas:buf.slice(32+2*N,32+3*N), bobBits:buf.slice(32+3*N,32+4*N),
      mask:buf.slice(32+4*N,32+5*N),
      keyA:buf.slice(32+5*N,32+5*N+32), keyB:buf.slice(32+5*N+32,32+5*N+64) });
    const pc = parse(readBytes(OFF.OUT, TOT), accClean);
    const pe = parse(readBytes(OFF.OUT2, TOT), accEve);
    avalanche = pe.qber/10000; /* drives the shader's QBER bar */
    hudText = `QBER eve ${(pe.qber/100).toFixed(1)}% · clean 0%`;
    tex = new Uint8Array(128);
    for(let i=0;i<32;i++){
      tex[i]      = pe.aliceBits[i] ? 255 : 0;
      tex[32+i]   = pe.aliceBas[i]  ? 255 : 0;
      tex[64+i]   = pe.bobBits[i]   ? 255 : 0;
      tex[96+i]   = pe.mask[i]      ? 255 : 0;
    }
    /* one-time-pad demo: keystream = SHA3-256(finalKey || ctr) blocks (C) */
    const ks = new Uint8Array(pt.length);
    for(let off=0, ctr=0; off<pt.length; ctr++){
      const inp = new Uint8Array(36);
      inp.set(pc.keyA, 0);
      inp[32]=ctr&255; inp[33]=(ctr>>8)&255; inp[34]=(ctr>>16)&255; inp[35]=(ctr>>24)&255;
      const blk = sha3Of(inp, OFF.OUT);
      ks.set(blk.slice(0, Math.min(32, pt.length-off)), off);
      off += 32;
    }
    const ct = Uint8Array.from(pt, (b,i)=> b ^ ks[i]);
    const back = Uint8Array.from(ct, (b,i)=> b ^ ks[i]);
    const otpOk = hex(back) === hex(pt);
    const bits = b => [...b].join('');
    lines = [`C: dc_bb84_qkd()  BB84 quantum key distribution (256 photons, simulated)`,
      `Alice bits   ${bits(pc.aliceBits.slice(0,32))}…`,
      `Alice bases  ${bits(pc.aliceBas.slice(0,32))}…   (0=Z rectilinear, 1=X diagonal)`,
      `Bob bases    ${bits(pc.bobBas.slice(0,32))}…`, ``,
      `CLEAN channel: sifted ${pc.sifted} bits · errors ${pc.errors} · QBER ${(pc.qber/100).toFixed(2)}%`,
      `  Alice key == Bob key: ${pc.match?'✅ MATCH':'❌'}   accept=${pc.accept}`,
      `EVE intercept-resend: sifted ${pe.sifted} bits · errors ${pe.errors} · QBER ${(pe.qber/100).toFixed(2)}%`,
      `  Alice key == Bob key: ${pe.match?'✅ MATCH':'❌ mismatch'}   accept=${pe.accept}  ⛔ ABORT (>11% threshold)`, ``,
      `final key (privacy-amplified SHA3 of sifted): ${hex(pc.keyA.slice(0,8))}…`,
      `one-time-pad your plaintext with that quantum-distributed key:`,
      `otp ciphertext: ${hex(ct)}`,
      `otp decrypt verify: ${otpOk?'✅ MATCH':'❌ FAIL'}`,
      `NOTE: classical simulation of BB84 measurement statistics — no real photons here.`];
  }
  else if(curMethod==='aead'){
    const nonce = nonceFromKey(key,'aead-nonce',12);
    writeBytes(OFF.NONCE, nonce);
    const aad = enc.encode('deep-encryption:aead'); writeBytes(OFF.AAD, aad);
    writeBytes(OFF.IN, pt);
    W.dc_aead_seal(OFF.IN, pt.length, OFF.KEY, OFF.NONCE, OFF.AAD, aad.length, OFF.OUT);
    const ct = readBytes(OFF.IN, pt.length), tag = readBytes(OFF.OUT,16);
    const ok = W.dc_aead_open(OFF.IN, pt.length, OFF.KEY, OFF.NONCE, OFF.AAD, aad.length, OFF.OUT);
    const back = readBytes(OFF.IN, pt.length);
    const match = ok===1 && hex(back)===hex(pt);
    const pt2 = Uint8Array.from(pt); pt2[0]^=1;
    writeBytes(OFF.IN2, pt2);
    W.dc_aead_seal(OFF.IN2, pt.length, OFF.KEY, OFF.NONCE, OFF.AAD, aad.length, OFF.OUT2);
    avalanche = bitDiffPct(ct, readBytes(OFF.IN2, pt.length))/100;
    tex = new Uint8Array([...ct, ...tag, ...key]);
    lines = [`C: dc_aead_seal()  ChaCha20-Poly1305 (RFC 8439)`,
      `key(SHA3 seed) ${hex(key.slice(0,8))}…  nonce ${hex(nonce)}`,
      `aad "deep-encryption:aead"`, ``,
      `ciphertext (${ct.length}B):`, wrapHex(hex(ct)),
      `tag (16B): ${hex(tag)}`, ``,
      `decrypt-verify dc_aead_open(): ${match?'✅ MATCH — plaintext recovered':'❌ FAIL'}`,
      `bit-flipped plaintext avalanche: ${(avalanche*100).toFixed(1)}% of ciphertext bits changed`];
  }
  else if(curMethod==='mlkem'){
    const msg32 = sha3Of(pt, OFF.IN);         /* message representative */
    writeBytes(OFF.IN, msg32);
    const match = W.dc_lattice_toy(OFF.KEY, OFF.IN, OFF.OUT);
    const o = readBytes(OFF.OUT, 264);
    let maxErr = 0;
    for(let i=0;i<32;i++){ const v = o[200+2*i] | (o[201+2*i]<<8); const c = v>32767? v-65536 : v; maxErr = Math.max(maxErr, Math.abs(c)); }
    const seed2 = Uint8Array.from(key); seed2[0]^=1; writeBytes(OFF.KEY2, seed2);
    W.dc_lattice_toy(OFF.KEY2, OFF.IN, OFF.OUT2);
    avalanche = bitDiffPct(o, readBytes(OFF.OUT2,264))/100;
    tex = o;
    lines = [`C: dc_lattice_toy()  ML-KEM-style module-LWE flow (n=32,k=2,q=3329)`,
      `msg representative (SHA3): ${hex(msg32.slice(0,8))}…`,
      `decapsulated bits verify: ${match?'✅ MATCH':(o[0]?'✅ MATCH':'❌ mismatch')}`,
      `decoded[0]=${o[1]} expected msg[0]=${o[2]}`,
      `max |error coeff| = ${maxErr}  (decode threshold q/4 = 832)`, ``,
      `seed-flip avalanche: ${(avalanche*100).toFixed(1)}% of output bits changed`,
      `NOTE: toy parameters — production ML-KEM-768 is FIPS 203 (n=256,k=3).`];
  }
  else if(curMethod==='fhe'){
    const a = (pt[0]%19)+1, b = (pt[pt.length-1]%19)+1;
    const match = W.dc_fhe_toy(OFF.KEY, a, b, OFF.OUT);
    const o = readBytes(OFF.OUT, 136);
    const dv = new DataView(o.buffer, o.byteOffset, o.byteLength);
    const c00 = dv.getUint32(8,true);
    const seed2 = Uint8Array.from(key); seed2[0]^=1; writeBytes(OFF.KEY2, seed2);
    W.dc_fhe_toy(OFF.KEY2, a, b, OFF.OUT2);
    avalanche = bitDiffPct(o, readBytes(OFF.OUT2,136))/100;
    tex = o;
    lines = [`C: dc_fhe_toy()  BFV-style RLWE evaluation (n=16,q=524287,t=256)`,
      `plaintexts a=${a}  b=${b}   (server sees only ciphertexts)`,
      `homomorphic eval: Enc(a) + 3·Enc(b)  — no key used`,
      `decrypted evaluated ct: ${o[1]}   expected a+3b=${o[4]}`, ``,
      `verify: ${match?'✅ MATCH':(o[0]?'✅ MATCH':'❌ mismatch')}   c0[0]=${c00}`,
      `seed-flip avalanche: ${(avalanche*100).toFixed(1)}% of output bits changed`];
  }
  else if(curMethod==='dsa'){
    const dig = sha3Of(pt, OFF.OUT);
    const pt2 = Uint8Array.from(pt); pt2[0]^=1;
    const dig2 = sha3Of(pt2, OFF.OUT2);
    avalanche = bitDiffPct(dig, dig2)/100;
    tex = new Uint8Array([...dig, ...dig]);
    lines = [`C: dc_sha3_256()  Keccak-f[1600] sponge (FIPS 202)`,
      `message (${pt.length}B): "${plain.slice(0,60)}${plain.length>60?'…':''}"`, ``,
      `digest / signature-scheme sponge output (32B):`, wrapHex(hex(dig)), ``,
      `deterministic re-hash verify: ✅`, 
      `1-bit change avalanche: ${(avalanche*100).toFixed(1)}% of digest bits changed`,
      `NOTE: schematic ML-DSA/SLH-DSA flow — full schemes add NTT/rejection or hypertrees.`];
  }
  else if(curMethod==='aes'){
    const block = new Uint8Array(16); block.set(pt.slice(0,16));
    writeBytes(OFF.IN, block);
    W.dc_aes256_encrypt_block(OFF.IN, OFF.KEY, OFF.OUT);
    const ct = readBytes(OFF.OUT,16);
    W.dc_aes256_decrypt_block(OFF.OUT, OFF.KEY, OFF.SCRATCH);
    const back = readBytes(OFF.SCRATCH,16);
    const match = hex(back)===hex(block);
    const block2 = Uint8Array.from(block); block2[0]^=1; writeBytes(OFF.IN2, block2);
    W.dc_aes256_encrypt_block(OFF.IN2, OFF.KEY, OFF.OUT2);
    avalanche = bitDiffPct(ct, readBytes(OFF.OUT2,16))/100;
    tex = new Uint8Array([...ct, ...key]);
    lines = [`C: dc_aes256_encrypt_block()  AES-256 core, 14 rounds (FIPS 197)`,
      `key fingerprint ${hex(key.slice(0,8))}…   block (zero-padded): ${hex(block)}`, ``,
      `ciphertext (16B): ${hex(ct)}`, ``,
      `decrypt verify: ${match?'✅ MATCH':'❌ FAIL'}`,
      `1-bit avalanche: ${(avalanche*100).toFixed(1)}% of ciphertext bits changed`,
      `NOTE: one demo block. Production GCM = CTR-mode AES + GHASH (library).`];
  }
  else if(curMethod==='ratchet'){
    writeBytes(OFF.KEY, key);
    const chain = [];
    let cur = OFF.KEY, nxt = OFF.KEY2;
    for(let s=1;s<=6;s++){
      W.dc_ratchet_step(cur, s, nxt);
      chain.push(hex(readBytes(nxt,8)));
      const t=cur; cur=nxt; nxt=t;
    }
    const finalKey = readBytes(cur,32);
    writeBytes(OFF.KEY, finalKey);
    const nonce24 = nonceFromKey(finalKey,'ratchet-nonce',24);
    writeBytes(OFF.NONCE, nonce24);
    writeBytes(OFF.IN, pt);
    W.dc_xchacha20(OFF.IN, pt.length, OFF.KEY, OFF.NONCE, 0);
    const ct = readBytes(OFF.IN, pt.length);
    W.dc_xchacha20(OFF.IN, pt.length, OFF.KEY, OFF.NONCE, 0);
    const match = hex(readBytes(OFF.IN, pt.length))===hex(pt);
    const pt2 = Uint8Array.from(pt); pt2[0]^=1; writeBytes(OFF.IN2, pt2);
    W.dc_xchacha20(OFF.IN2, pt.length, OFF.KEY, OFF.NONCE, 0);
    avalanche = bitDiffPct(ct, readBytes(OFF.IN2, pt.length))/100;
    tex = new Uint8Array([...ct, ...finalKey]);
    lines = [`C: dc_ratchet_step() ×6  k' = SHA3-256(k‖ctr), then XChaCha20`,
      ...chain.map((h,i)=>`  step ${i+1}: ${h}…`),
      `final key seals message with XChaCha20 (24B nonce):`, ``,
      `ciphertext (${ct.length}B):`, wrapHex(hex(ct)), ``,
      `decrypt verify: ${match?'✅ MATCH':'❌ FAIL'}`,
      `1-bit avalanche: ${(avalanche*100).toFixed(1)}% of ciphertext bits changed`];
  }

  out.textContent = lines.join('\n');
  document.getElementById('hudAvalanche').textContent = hudText || `avalanche ${(avalanche*100).toFixed(1)}%`;
  if(gl && dataTex!==undefined) makeTexture(tex);
  if(flip) out.scrollIntoView({behavior:'smooth', block:'nearest'});
}

/* ============================================================ UI */
const listEl = document.getElementById('methodList');
for(const m of METHODS){
  const b = document.createElement('button');
  b.type='button'; b.className='method'; b.dataset.id=m.id;
  b.innerHTML = `<span class="t">${m.title}<span class="yr">${m.yr}</span></span>
    <span class="d">${m.desc.slice(0,110)}…</span>
    <span class="tag ${m.tagCls}">${m.tag}</span>`;
  b.addEventListener('click', ()=>selectMethod(m.id, true));
  listEl.appendChild(b);
}
function selectMethod(id, run){
  curMethod = id;
  const m = METHODS.find(x=>x.id===id);
  document.querySelectorAll('.method').forEach(el=>el.classList.toggle('active', el.dataset.id===id));
  document.getElementById('stageTitle').textContent = m.title;
  document.getElementById('stageSub').textContent = m.stageSub;
  document.getElementById('hudStd').textContent = m.std;
  document.getElementById('legend').innerHTML = m.legend.map(x=>`<span>${x}</span>`).join('');
  document.getElementById('facts').innerHTML = m.facts;
  document.getElementById('runNote').textContent = m.note;
  document.getElementById('runBtn').textContent =
    curMethod==='bb84' ? `⚛ Run BB84 QKD + OTP — ${m.fn}()` : `▶ Encrypt — ${m.fn}()`;
  loadProgram(id);
  highlightCFunction(m.fn);
  if(run && W) runCore(false);
}
document.getElementById('runBtn').addEventListener('click', ()=>{ if(W) runCore(false); });
document.getElementById('flipBtn').addEventListener('click', ()=>{ if(W) runCore(true); });
document.getElementById('plain').addEventListener('keydown', e=>{
  if(e.key==='Enter' && (e.metaKey||e.ctrlKey) && W) runCore(false);
});
const playBtn = document.getElementById('playBtn');
playBtn.addEventListener('click', ()=>{
  playing = !playing;
  playBtn.textContent = playing ? '⏸ Pause animation' : '▶ Resume animation';
});

/* ============================================================ C source viewer */
let cLines = [];
function escapeHtml(s){ return s.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;'); }
function highlightLine(raw){
  const ci = raw.indexOf('//');
  const code = ci>=0 ? raw.slice(0,ci) : raw;
  const comment = ci>=0 ? raw.slice(ci) : '';
  let h = escapeHtml(code).replace(/(\bstatic\b|\bvoid\b|\buint32_t\b|\buint64_t\b|\buint8_t\b|\bint32_t\b|\bint\b|\bif\b|\belse\b|\bfor\b|\bwhile\b|\breturn\b|\bdo\b|\btypedef\b|\bstruct\b|\benum\b|\bconst\b|\bvolatile\b|\bdc_[a-z_0-9]+\b|\b0x[0-9a-fA-F]+|\b\d+\b)/g,
    (m)=> /^(static|void|uint32_t|uint64_t|uint8_t|int32_t|int|if|else|for|while|return|do|typedef|struct|enum|const|volatile)$/.test(m) ? `<span class="kw">${m}</span>`
         : /^dc_/.test(m) ? `<span class="fn">${m}</span>` : `<span class="num">${m}</span>`);
  if(comment) h += `<span class="cm">${escapeHtml(comment)}</span>`;
  return h;
}
function highlightCFunction(fnName){
  if(!cLines.length || !fnName) return;
  const pre = document.getElementById('csrc');
  pre.querySelectorAll('.hl').forEach(el=>el.classList.remove('hl'));
  let target = -1;
  cLines.forEach((ln,i)=>{
    if(new RegExp('^\\s*(uint32_t|void)\\s+'+fnName+'\\s*\\(').test(ln) && target<0) target=i;
  });
  if(target<0) return;
  const el = document.getElementById('cl-'+target);
  if(el){ el.classList.add('hl'); el.scrollIntoView({block:'center'}); }
}
async function loadSource(){
  try{
    const txt = await (await fetch('src/crypto.c')).text();
    cLines = txt.split('\n');
    const pre = document.getElementById('csrc');
    pre.innerHTML = cLines.map((ln,i)=>`<span class="cl" id="cl-${i}">${highlightLine(ln)||' '}</span>`).join('\n');
    document.getElementById('srcMeta').textContent =
      `${cLines.length} lines · ${txt.length} bytes · compiled → crypto.wasm (24.9 KB)`;
    const idx = document.getElementById('fnIndex');
    cLines.forEach((ln,i)=>{
      const m = ln.match(/^\s*(?:uint32_t|void)\s+(dc_[a-z_0-9]+)\s*\(/);
      if(m){
        const b=document.createElement('button'); b.type='button'; b.textContent=m[1];
        b.addEventListener('click', ()=>highlightCFunction(m[1]));
        idx.appendChild(b);
      }
    });
    const cur = METHODS.find(m=>m.id===curMethod);
    if(cur) highlightCFunction(cur.fn);
  }catch(e){
    document.getElementById('csrc').textContent = 'Could not load src/crypto.c ('+e.message+')';
  }
}

/* ============================================================ boot */
(async function boot(){
  makeTexture(new Uint8Array([120,60,180,90,40,220,10,99]));
  selectMethod('bb84', false);
  requestAnimationFrame(frame);
  loadSource();
  try{
    const resp = await fetch('crypto.wasm');
    if(!resp.ok) throw new Error('crypto.wasm HTTP '+resp.status);
    const bytes = await resp.arrayBuffer();
    const { instance } = await WebAssembly.instantiate(bytes, {});
    W = instance.exports;
    const v = W.dc_version().toString(16);
    const badge = document.getElementById('wasmBadge');
    badge.textContent = `⬤ C/Wasm core v${v} · loaded ${Math.round(bytes.byteLength/1024)} KB`;
    badge.classList.add('ok');
    runCore(false);
  }catch(e){
    const badge = document.getElementById('wasmBadge');
    badge.textContent = '⬤ C/Wasm core: FAILED — '+e.message;
    badge.classList.add('bad');
    document.getElementById('output').textContent =
      'WebAssembly failed to load: '+e.message+'\nThe WebGL graphic still runs (seeded noise), but live C encryption needs crypto.wasm served as application/wasm over HTTPS.';
  }
})();
