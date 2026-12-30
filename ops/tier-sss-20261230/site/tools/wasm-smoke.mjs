import {readFileSync} from 'node:fs'; import {createHash,randomBytes} from 'node:crypto';
const bytes=readFileSync(process.argv[2]);
const mod=await WebAssembly.compile(bytes);
console.log('imports',WebAssembly.Module.imports(mod).length, WebAssembly.Module.imports(mod));
console.log('exports',WebAssembly.Module.exports(mod).map(e=>e.name).join(','));
const instance=await WebAssembly.instantiate(mod,{});
const e=instance.exports; const mem=()=>new Uint8Array(e.memory.buffer); // refresh: memory.grow detaches
const inp=e.input_ptr(), out=e.output_ptr();
function op(o,data){mem().set(data,inp);const n=e.pq_op(o,data.length);if(n<0)throw new Error('op'+o+' err '+n);return Buffer.from(mem().slice(out,out+n));}
const seed=randomBytes(96), pub=op(1,seed); console.log('pub',pub.length,createHash('sha256').update(pub).digest('hex').slice(0,16));
const pt=Buffer.from('Meet at the archive at nine. — PQ demo ✓','utf8');
const env=op(2,Buffer.concat([pub,randomBytes(88),pt])); console.log('env',env.length,env.subarray(0,8).toString(),createHash('sha256').update(env).digest('hex'));
const back=op(3,Buffer.concat([seed,env])); console.log('roundtrip',back.equals(pt),back.toString());
const bad=Buffer.from(env);bad[bad.length-1]^=1;mem().set(Buffer.concat([seed,bad]),inp);console.log('tamper code',e.pq_op(3,96+bad.length));
console.log('padme 100,1025,16388',e.pq_padme(100),e.pq_padme(1025),e.pq_padme(16388),'version',e.pq_version());
