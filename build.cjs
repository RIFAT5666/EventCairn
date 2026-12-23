const fs=require('node:fs');
const path=require('node:path');
const read=name=>fs.readFileSync(path.join(__dirname,name),'utf8');
const html=read('shell.html').replace('/* VERIFIER */',()=>read('verifier.js')).replace('/* APP */',()=>read('app.js'));
fs.writeFileSync(path.join(__dirname,'index.html'),html);
