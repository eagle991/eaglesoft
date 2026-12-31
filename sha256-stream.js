/* EagleSoft: incremental SHA-256 integrity checker; reads only bounded slices of a selected local Blob. */
(function(root,factory){const api=factory();if(typeof module==='object'&&module.exports)module.exports=api;else root.EagleSha256=api})(typeof globalThis!=='undefined'?globalThis:this,function(){
'use strict';
const K=new Uint32Array([
0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2]);
const rotr=(x,n)=>(x>>>n)|(x<<(32-n));
class IncrementalSHA256 {
 constructor(){this.h=new Uint32Array([0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19]);this.buf=new Uint8Array(64);this.w=new Uint32Array(64);this.used=0;this.length=0;this.result=null}
 block(view,offset){const w=this.w,h=this.h;for(let i=0;i<16;i++)w[i]=view.getUint32(offset+i*4,false);for(let i=16;i<64;i++){const a=w[i-15],b=w[i-2];w[i]=(w[i-16]+(rotr(a,7)^rotr(a,18)^(a>>>3))+w[i-7]+(rotr(b,17)^rotr(b,19)^(b>>>10)))>>>0}let a=h[0],b=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],hh=h[7];for(let i=0;i<64;i++){const t1=(hh+(rotr(e,6)^rotr(e,11)^rotr(e,25))+((e&f)^((~e)&g))+K[i]+w[i])>>>0,t2=((rotr(a,2)^rotr(a,13)^rotr(a,22))+((a&b)^(a&c)^(b&c)))>>>0;hh=g;g=f;f=e;e=(d+t1)>>>0;d=c;c=b;b=a;a=(t1+t2)>>>0}h[0]=(h[0]+a)>>>0;h[1]=(h[1]+b)>>>0;h[2]=(h[2]+c)>>>0;h[3]=(h[3]+d)>>>0;h[4]=(h[4]+e)>>>0;h[5]=(h[5]+f)>>>0;h[6]=(h[6]+g)>>>0;h[7]=(h[7]+hh)>>>0}
 update(data){if(this.result!==null)throw Error('SHA-256 уже завершена');if(!(data instanceof Uint8Array))throw TypeError('Ожидается Uint8Array');if(!Number.isSafeInteger(this.length+data.byteLength))throw RangeError('Размер нельзя представить точно');this.length+=data.byteLength;let i=0;if(this.used){const n=Math.min(64-this.used,data.length);this.buf.set(data.subarray(0,n),this.used);this.used+=n;i=n;if(this.used===64){this.block(new DataView(this.buf.buffer),0);this.used=0}}const view=new DataView(data.buffer,data.byteOffset,data.byteLength);for(;i+64<=data.length;i+=64)this.block(view,i);if(i<data.length){this.used=data.length-i;this.buf.set(data.subarray(i),0)}return this}
 digestHex(){if(this.result!==null)return this.result;const bytes=new Uint8Array(this.used<56?64:128);bytes.set(this.buf.subarray(0,this.used));bytes[this.used]=0x80;const bits=BigInt(this.length)*8n,view=new DataView(bytes.buffer);view.setUint32(bytes.length-8,Number(bits>>32n),false);view.setUint32(bytes.length-4,Number(bits&0xffffffffn),false);for(let i=0;i<bytes.length;i+=64)this.block(view,i);this.result=Array.from(this.h,n=>n.toString(16).padStart(8,'0')).join('');return this.result}
}
const MAX_CHUNK=16*1024*1024,DEFAULT_CHUNK=4*1024*1024;
function abort(signal){if(signal?.aborted){const e=new Error('Расчёт отменён');e.name='AbortError';throw e}}
async function hashBlob(file,{signal,onProgress,chunkSize=DEFAULT_CHUNK}={}){if(!file||!Number.isSafeInteger(file.size)||file.size<0||typeof file.slice!=='function')throw TypeError('Недопустимый локальный файл');if(!Number.isInteger(chunkSize)||chunkSize<1||chunkSize>MAX_CHUNK)throw TypeError('Недопустимый размер части файла');const h=new IncrementalSHA256(),total=file.size;abort(signal);onProgress?.(0,total);for(let offset=0;offset<total;){abort(signal);const end=Math.min(offset+chunkSize,total);const part=file.slice(offset,end);if(!part||typeof part.arrayBuffer!=='function')throw Error('Не удалось открыть часть файла');const b=await part.arrayBuffer();abort(signal);if(b.byteLength!==end-offset)throw Error('Размер прочитанной части изменился; выберите файл заново');h.update(new Uint8Array(b));offset=end;onProgress?.(offset,total);await new Promise(r=>setTimeout(r,0));}abort(signal);return h.digestHex()}
return {IncrementalSHA256,hashBlob,DEFAULT_CHUNK,MAX_CHUNK};
});
