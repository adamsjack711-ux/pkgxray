'use strict';
// In-container, loopback-only HTTPS service; no proxy or outward connection.
const fs=require('node:fs'),https=require('node:https'),path=require('node:path');
https.createServer({key:fs.readFileSync('/registry/server.key'),cert:fs.readFileSync('/registry/server.pem')},(req,res)=>{
 const data=JSON.parse(fs.readFileSync('/registry/packages.json')),url=new URL(req.url,'https://registry.fixture:8443');fs.appendFileSync('/work/requests.jsonl',JSON.stringify({method:req.method,path:url.pathname,host:req.headers.host})+'\n');
 const pkg=Object.values(data).find(p=>new URL(p.dist.tarball).pathname===url.pathname);if(!pkg){res.writeHead(404);return res.end('{}');}res.writeHead(200,{'content-type':'application/octet-stream'});res.end(fs.readFileSync('/registry/archives/'+pkg.name+'.tgz'));
}).listen(8443,'127.0.0.1',()=>process.send?.('ready'));
