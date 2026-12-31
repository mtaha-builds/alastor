// Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
// Draws every SVG in the readme folder. Text is turned into outlines, so the images need no font.
// Run in this folder: npm i --no-save fontkit wawoff2 && node build.mjs [name]
// The brand files are read from ../../brand/. The fonts are read from the plugin; set FONTS to use another folder.
import fs from 'fs'; import {fileURLToPath} from 'url'; import * as fk from 'fontkit'; import wa from 'wawoff2';
const at=p=>fileURLToPath(new URL(p,import.meta.url)).replace(/\\/g,'/'), OUT=at('../'), BR=at('../../brand/'), FD=(process.env.FONTS||at('../../../plugin/alastor/assets/fonts')).replace(/[\\/]*$/,'/');
const F=async n=>fk.create(Buffer.from(await wa.decompress(fs.readFileSync(FD+n))));
const sans=await F('instrument-sans-latin.woff2'), mono=await F('jetbrains-mono-latin.woff2');
const FONTS={4:sans.getVariation({wght:400}),5:sans.getVariation({wght:500}),6:sans.getVariation({wght:600}),m:mono.getVariation({wght:500})};
const TH={
 dark:{bg:'#0b0b0c',surface:'#131315',raised:'#1b1b1e',line:'#2a2a2e',edge:'#4b4a4b',text:'#ece9e4',dim:'#a19d96',metal:'#d3cec6',amber:'#e8a552',glow:'#ffdca6',crit:'#ff857b',high:'#f39a62',med:'#dcc266',low:'#93b4cf',ok:'#86c49a',lock:'dark'},
 light:{bg:'#ffffff',surface:'#f3f2f0',raised:'#ffffff',line:'#dcdad6',edge:'#b4b1ab',text:'#17171a',dim:'#63605b',metal:'#4a4843',amber:'#a86413',glow:'#a86413',crit:'#b01f18',high:'#9c420c',med:'#6f5800',low:'#315d80',ok:'#246442',lock:'light'}};
const r1=n=>+n.toFixed(1), VW=830;
let c, defs, used, boxes, W=VW, H;
const warn=[];let cur='';
function T(x,y,s,o={}){ const {size=25,w=4,fill=c.dim,a='start'}=o; const f=FONTS[w],k=size/f.unitsPerEm,run=f.layout(s);
  const adv=run.positions.reduce((n,p)=>n+p.xAdvance,0)*k; let X=a==='end'?x-adv:a==='middle'?x-adv/2:x, px=0,out='';
  run.glyphs.forEach((g,i)=>{const p=run.positions[i]; if(g.path.commands.length){const id=`g${w}${g.id}`; if(!used.has(id)){used.add(id);defs.push(`<path id="${id}" d="${g.path.toSVG().replace(/-?\d+\.\d+/g,m=>Math.round(m))}"/>`)} out+=`<use href="#${id}"${px?` x="${Math.round(px)}"`:''}/>`} if(g.id===0)warn.push(cur+': no glyph '+s); px+=p.xAdvance});
  const b=[X,y-size*.74,X+adv,y+size*.2]; if(b[0]<28||b[2]>W-28||b[3]>H-8)warn.push(`${cur}: outside "${s}" ${b.map(r1)}`);
  for(const q of boxes) if(b[0]<q[2]&&q[0]<b[2]&&b[1]<q[3]-6&&q[1]<b[3])warn.push(`${cur}: "${s}" overlaps "${q[4]}"`);
  boxes.push([...b,s]);
  return `<g fill="${fill}" transform="translate(${r1(X)} ${r1(y)}) scale(${+k.toFixed(5)} ${-+k.toFixed(5)})">${out}</g>`; }
const title=(s,y=66)=>T(48,y,s,{size:36,w:6,fill:c.text});
const L=(d,o={})=>`<path d="${d}" fill="${o.f||'none'}" stroke="${o.s||c.metal}" stroke-width="${o.w||2}"${o.d?` stroke-dasharray="${o.d}"`:''}${o.o?` opacity="${o.o}"`:''}${o.x||''} stroke-linecap="${o.cap||'round'}" stroke-linejoin="round"/>`;
const R=(x,y,w,h,f,o={})=>`<rect x="${x}" y="${y}" width="${w}" height="${h}" rx="${o.rx??10}" fill="${f}"${o.s?` stroke="${o.s}" stroke-width="${o.w||1.5}"`:''}${o.d?` stroke-dasharray="${o.d}"`:''}${o.o?` opacity="${o.o}"`:''}/>`;
const C=(x,y,r,f,o={})=>`<circle cx="${x}" cy="${y}" r="${r}" fill="${f}"${o.s?` stroke="${o.s}" stroke-width="${o.w||2}"`:''}${o.d?` stroke-dasharray="${o.d}"`:''}${o.o?` opacity="${o.o}"`:''}/>`;
const G=(x,y,s,b)=>`<g transform="translate(${x} ${y})${s!==1?` scale(${s})`:''}">${b}</g>`;
let hz=0;
// The horizon: the 1 px line of warm light, with its glow in dark only.
function horizon(x1,x2,y,peak=(x1+x2)/2,fade=true,rx=r1((x2-x1)*.36)){ const i='h'+(++hz),p=r1((peak-x1)/(x2-x1));
  defs.push(`<linearGradient id="${i}" gradientUnits="userSpaceOnUse" x1="${x1}" y1="0" x2="${x2}" y2="0"><stop offset="0" stop-color="${c.amber}" stop-opacity="${fade?0:1}"/><stop offset="${p}" stop-color="${c.glow}"/><stop offset="1" stop-color="${c.amber}" stop-opacity="${fade?0:1}"/></linearGradient>`);
  let g=''; if(c.lock==='dark'){defs.push(`<radialGradient id="${i}g"><stop offset="0" stop-color="#f0b468" stop-opacity=".42"/><stop offset=".4" stop-color="#e8a552" stop-opacity=".12"/><stop offset="1" stop-color="#e8a552" stop-opacity="0"/></radialGradient>`); g=`<ellipse cx="${peak}" cy="${y}" rx="${rx}" ry="15" fill="url(#${i}g)"/>`;}
  return g+`<rect x="${x1}" y="${y-.8}" width="${x2-x1}" height="1.6" fill="url(#${i})"/>`; }
const arrow=(x,y,dir,col=c.metal,s=8)=>{const d={r:`M${x-s} ${y-s}L${x} ${y}L${x-s} ${y+s}`,l:`M${x+s} ${y-s}L${x} ${y}L${x+s} ${y+s}`,d:`M${x-s} ${y-s}L${x} ${y}L${x+s} ${y-s}`,u:`M${x-s} ${y+s}L${x} ${y}L${x+s} ${y+s}`}[dir];return L(d,{s:col,w:2.5})};
// brand
const read=n=>fs.readFileSync(BR+n,'utf8');
const one=n=>read(n).match(/ d="([^"]+)"/)[1];
function mark(x,y,px){ // metal mark with the amber eye on dark, one colour on light, as the brand rules ask
  const k=+(px/512).toFixed(4); if(c.lock==='light')return G(x,y,k,`<path fill="${c.text}" d="${one('alastor-mark-mono.svg')}"/>`);
  const s=read('alastor-mark.svg'),i=s.indexOf('</defs>'); defs.push(s.slice(s.indexOf('<defs>')+6,i).replace(/\n\s*/g,''));
  return G(x,y,k,s.slice(i+7).replace(/<!--[\s\S]*?-->|<\/?g>|<\/svg>/g,'').replace(/\n\s*/g,'')); }
const wordmark=(x,y,w)=>G(x,y,+(w/1135.2).toFixed(4),`<path fill="${c.text}" d="${one('alastor-wordmark.svg')}"/>`);
// a file: sheet with folded corner and three lines
const sheet=(x,y,w=54,h=68,o={})=>{const s=o.s||c.edge,q=14;let b=L(`M${x} ${y}h${w-q}l${q} ${q}v${h-q}h${-w}zM${x+w-q} ${y}v${q}h${q}`,{s,f:o.f||c.raised,d:o.d,w:o.w||2});
  if(!o.empty)b+=L([0,1,2].map(i=>`M${x+11} ${y+28+i*12}h${[w-24,w-32,w-26][i]}`).join(''),{s:o.ink||s,w:3});return b;};
const cross=(x,y,s,col)=>L(`M${x-s} ${y-s}L${x+s} ${y+s}M${x+s} ${y-s}L${x-s} ${y+s}`,{s:col,w:3});
const tick=(x,y,s,col)=>L(`M${x-s} ${y}l${s*.7} ${s*.7}L${x+s} ${y-s*.7}`,{s:col,w:3});

const A={};
A['alastor-readme-hero']={h:480,t:'ALASTOR, a free, open source security plugin for WordPress',
 d:'The ALASTOR mark: a sharp metal hood with one watching eye. The outline of the hood repeats on both sides of it, and dashed tracks that run in from the left and right stop at the outermost line. Below are the name, a thin line of amber light and the tagline: Finds, explains, repairs.',
 b(){let o='';const cx=415,ey=188,m=224/512; // ey: height of the eye, the centre of every echo
  // the outer edge of the hood is an arc of radius 942 around (920 680) in the mark's own units
  const at=(g,Y,sd)=>[r1(cx-sd*(256-920+Math.sqrt(942**2-(680-Y)**2))*m*g),r1(ey+(Y-306)*m*g)];
  const E=[1.4,1.8,2.2],top=[84,128,154];
  for(const sd of [1,-1]){E.forEach((g,i)=>{const [a,b]=at(g,344,sd),[x,y]=at(g,top[i],sd),r=r1(942*m*g);o+=L(`M${a} ${b}A${r} ${r} 0 0 ${sd===1?1:0} ${x} ${y}`,{s:c.metal,w:[1.6,1.6,2][i],o:[.35,.55,1][i]});});
   // tracks that run in from the side and stop at the outer line
   for(const [Y,x0] of [[186,104],[250,48],[314,76]]){const i=2,[x,y]=at(E[i],Y,sd),[x1,y1]=at(E[i],Y+13/m/E[i],sd),[x2,y2]=at(E[i],Y-13/m/E[i],sd);
    o+=L(`M${sd===1?x0:830-x0} ${y}H${r1(x-sd*12)}`,{s:c.metal,w:2,d:'2 9'})+L(`M${x1} ${y1}L${x2} ${y2}`,{s:c.text,w:5});}}
  return o+mark(cx-112,r1(ey-306*m),224)+wordmark(215,300,400)+T(415,383,'Finds, explains, repairs',{size:28,w:5,fill:c.dim,a:'middle'})+horizon(90,740,408)+T(415,444,'Free, open source security for WordPress',{size:26,fill:c.text,a:'middle'});}};

A['alastor-product-overview']={h:580,t:'ALASTOR follows the trail and guards the site',
 d:'Two columns with the ALASTOR mark between them. Follows the trail: findings, changes and ways back in. Guards the site: blocked requests, open doors and vulnerable parts. A line of light runs through both. On the left, solid marks form a trail that leads to the mark. On the right, outlined marks each stand behind a bar.',
 b(){let o=T(48,76,'Follows the trail',{size:36,w:6,fill:c.text})+T(48,114,'to find what got in')+T(782,76,'Guards the site',{size:36,w:6,fill:c.text,a:'end'})+T(782,114,'to make entry harder',{a:'end'});
  o+=mark(371,26,88);o+=L('M415 122V540',{s:c.edge,w:1.5});
  const y=182; o+=horizon(48,782,y,415);
  const f=c.metal,dia=x=>`M${x} ${y-11}L${x+11} ${y}L${x} ${y+11}L${x-11} ${y}Z`;
  for(const [x,k] of [[92,0],[166,1],[232,0],[290,2],[338,1],[376,0]]) o+=k===0?C(x,y,9,f):k===1?R(x-8,y-8,16,16,f,{rx:2}):`<path fill="${f}" d="${dia(x)}"/>`;
  for(const [x,k] of [[522,0],[636,2],[750,1]]){o+=L(`M${x-28} ${y-17}v34`,{s:c.text,w:5});o+=k===0?C(x,y,9,c.bg,{s:f}):k===1?R(x-8,y-8,16,16,c.bg,{rx:2,s:f,w:2}):`<path fill="${c.bg}" stroke="${f}" stroke-width="2" d="${dia(x)}"/>`;}
  const I=[ // icons in a 44 box
   L('M6 4h22l9 9v27H6zM28 4v9h9',{w:2.2})+C(20,25,6,c.metal)+L('M25 30l6 6',{w:3}),
   L('M4 13h26M23 6l7 7l-7 7M40 31H14M21 24l-7 7l7 7',{w:2.4}),
   L('M35 16A15 15 0 1 0 37 26M36 5v11H25',{w:2.4}),
   C(22,22,17,'none',{s:c.metal,w:2.2})+L('M10 10L34 34',{w:2.4}),
   L('M8 40V5h22v35M3 40h38M30 5l-13 6v33l13-4z',{w:2.2}),
   L('M22 3L38 10v12c0 10-7 16-16 20C13 38 6 32 6 22V10zM24 4l-6 13l8 5l-6 11',{w:2.2})];
  const L1=[['Findings','what looks wrong'],['Changes','what was altered'],['Ways back in','where code can return']],L2=[['Blocked requests','what was stopped'],['Open doors','settings to tighten'],['Vulnerable parts','what needs an update']];
  for(let i=0;i<3;i++){const Y=276+i*98; o+=G(48,Y-14,1,I[i])+T(112,Y+6,L1[i][0],{size:29,w:6,fill:c.text})+T(112,Y+40,L1[i][1]); o+=G(455,Y-14,1,I[i+3])+T(519,Y+6,L2[i][0],{size:29,w:6,fill:c.text})+T(519,Y+40,L2[i][1]);}
  return o;}};

A['alastor-security-workflow']={h:600,t:'The ALASTOR security workflow',
 d:'A loop with seven stops: scan, detect, investigate, approve, clean, verify and watch, then back to scan. A line of light crosses the loop at approve. Above it ALASTOR only reads. Below it ALASTOR makes the change you approved and keeps a copy first.',
 b(){let o=title('Nothing is cleaned until you approve');const t=226,b=446,m=336;
  o+=L(`M60 ${m}A110 110 0 0 1 170 ${t}H660A110 110 0 0 1 770 ${m}`,{s:c.metal,w:2,d:'1 8'});
  o+=L(`M770 ${m}A110 110 0 0 1 660 ${b}H170A110 110 0 0 1 60 ${m}`,{s:c.metal,w:5,cap:'butt'});
  const nod=(x,y,fill)=>C(x,y,13,fill?c.metal:c.bg,{s:c.metal,w:3});
  const X=[175,390,605];[['Scan','reads, never runs'],['Detect','gives a reason'],['Investigate','shows evidence']].forEach(([a,s],i)=>{o+=nod(X[i],t)+T(X[i],152,a,{size:30,w:6,fill:c.text,a:'middle'})+T(X[i],186,s,{a:'middle'});});
  [['Watch','for a return'],['Verify','scans again'],['Clean','keeps a copy']].forEach(([a,s],i)=>{o+=nod(X[i],b,1)+T(X[i],506,a,{size:30,w:6,fill:c.text,a:'middle'})+T(X[i],541,s,{a:'middle'});});
  o+=arrow(290,t,'r')+arrow(505,t,'r')+arrow(490,b,'l',c.metal,11)+arrow(275,b,'l',c.metal,11);
  o+=horizon(28,802,m,770,true,56);
  o+=T(100,m-22,'Above the line: only reading')+T(100,m+44,'Below it: what you approved')+T(734,m-22,'Approve',{size:30,w:6,fill:c.text,a:'end'})+T(734,m+44,'you decide',{a:'end'});
  o+=C(770,m,15,c.bg,{s:c.amber,w:3})+tick(770,m,6,c.amber);
  return o;}};

A['alastor-malware-detection']={h:590,t:'How ALASTOR detects malware',
 d:'A code file is read line by line. Four clues point out of it: a known pattern, hidden code, a file in the wrong place, and a file that differs from the official copy. The code is read as text and never run.',
 b(){let o=title('Every finding comes with its evidence');const x=48,y=112,w=318,h=372;
  o+=L(`M${x+10} ${y}h118l16 26h${w-154}a10 10 0 0 1 10 10v${h-46}a10 10 0 0 1 -10 10h${-w+20}a10 10 0 0 1 -10 -10v${-h+20}a10 10 0 0 1 10 -10z`,{s:c.edge,f:c.surface,w:2});
  const bar=(X,Y,W_,col=c.edge)=>R(X,Y,W_,9,col,{rx:4});
  const line=(Y,seg,col)=>{let X=x+24,s='';for(const [g,n] of seg){X+=g;s+=bar(X,Y,n,col);X+=n+9;}return s;};
  o+=L(`M${x+20} ${y+15}h70`,{s:c.crit,w:8});
  o+=line(166,[[0,60],[0,96],[0,40]])+line(188,[[22,110],[0,52]]);
  o+=line(210,[[22,36],[0,130],[0,30]],c.crit);
  o+=line(232,[[22,84]])+line(254,[[0,28]]);
  let X=x+46,s='';for(const n of [9,5,14,6,4,11,7,5,13,4,8,6,10,5,12,4,7]){s+=R(X,282,n,18,c.crit,{rx:1});X+=n+4.5;}o+=s;
  o+=line(318,[[0,120],[0,64]])+line(340,[[22,70],[0,90]]);
  o+=L(`M${x+24} 372h12M${x+30} 366v12`,{s:c.crit,w:2.5})+line(368,[[26,140],[0,44]],c.crit);
  o+=horizon(x-20,x+w+20,410,x+w/2);
  o+=`<g opacity=".45">`+line(430,[[0,90],[0,70]])+line(452,[[22,130]])+`</g>`;
  const E=[[y+15,136,c.crit,x+98,'Wrong place','code among uploads'],[214.5,219,c.crit,x+268,'Known pattern','matches a named rule'],[291,311,c.crit,x+w-55,'Hidden code','scrambled to avoid notice'],[372.5,403,c.crit,x+252,'Changed file','not the official copy']];
  E.forEach(([y0,y1,col,x0,a,b],i)=>{const e=446;o+=L(i===0?`M${x0} ${y0}H${e-20}`:`M${x0} ${y0}H400L${e-20} ${y1}`,{s:col,w:2});
   o+=C(e-12,i===0?y0:y1,7,col);const Y=(i===0?y0:y1);o+=T(e+10,Y+9,a,{size:29,w:6,fill:c.text})+T(e+10,Y+43,b);});
  o+=T(48,532,'The code is read as text and never run. ALASTOR says how')+T(48,564,'serious each finding is, and how sure it is.');
  return o;}};

A['alastor-file-integrity']={h:640,t:'How ALASTOR checks file integrity',
 d:'Five files compared with their reference, drawn as bar patterns. The first matches: same. The second differs in part: changed. The third is gone from the site: missing. The fourth is not in the reference: added. The fifth has no reference at all and is marked not verified.',
 b(){let o=title('Each file is compared with a reference');const y0=172,st=76,x1=48,x2=296,x3=552;
  o+=T(x1,132,'Reference')+T(x2,132,'On your site')+T(x3,132,'Result');
  const P=[[6,3,9,4,12,3,5,8,3,10,6,4],[3,10,4,6,3,8,12,3,5,4,9,6],[9,4,3,12,5,3,8,4,10,3,6,6],[4,8,3,5,10,6,3,9,3,12,4,6],[12,3,6,3,8,5,4,10,3,6,9,4]];
  const code=(x,y,p,ch)=>{let X=x,s='';p.forEach((n,i)=>{const hit=ch&&ch.includes(i);s+=`<rect x="${X}" y="${hit?y-5:y}" width="${n}" height="${hit?46:36}" fill="${hit?c.high:c.metal}"/>`;X+=n+10;});return s;};
  const gone=(x,y,t)=>R(x,y-6,186,48,'none',{rx:4,s:c.edge,d:'5 6'})+T(x+93,y+26,t,{a:'middle'});
  const res=[['Same',c.ok,(x,y)=>tick(x,y,9,c.ok)],['Changed',c.high,(x,y)=>L(`M${x} ${y-10}L${x+11} ${y+9}H${x-11}Z`,{s:c.high,w:3})],['Missing',c.crit,(x,y)=>C(x,y,10,'none',{s:c.crit,w:3})+L(`M${x-5} ${y}h10`,{s:c.crit,w:3})],['Added',c.med,(x,y)=>L(`M${x-10} ${y}h20M${x} ${y-10}v20`,{s:c.med,w:3})],['Not verified',c.dim,(x,y)=>C(x,y,10,'none',{s:c.dim,w:3,d:'4 4'})]];
  res.forEach(([n,col,ic],i)=>{const y=y0+i*st;o+=L(`M48 ${y-20}H782`,{s:c.line,w:1.2});
   o+=i===3?gone(x1,y,'not in it'):i===4?T(x1,y+26,'none exists'):code(x1,y,P[i]);o+=i===2?gone(x2,y,'gone'):code(x2,y,P[i],i===1?[4,5,8]:0);
   o+=ic(x3+12,y+18)+T(x3+38,y+27,n,{size:28,w:6,fill:c.text});});
  o+=L(`M48 ${y0+5*st-20}H782`,{s:c.line,w:1.2});
  o+=T(48,574,'The reference is the official release or your own baseline.')+T(48,607,'A file without one is never shown as clean.');
  return o;}};

A['alastor-persistence']={h:690,t:'The ways back in that ALASTOR checks',
 d:'A removed file in the middle of a ring. Eight paths lead back to it: must-use plugins, drop-in files, scheduled tasks, stored options, admin accounts, app passwords, code in uploads and server rules. Each path stops at the ring, where ALASTOR checks it.',
 b(){let o=title('Removing one file may not be enough');const cx=415,cy=336,r=100;
  const Lf=['Must-use plugins','Drop-in files','Scheduled tasks','Stored options'],Rt=['Admin accounts','App passwords','Code in uploads','.htaccess rules'],Y=[146,276,396,526],An=[128,157,-157,-128];
  const wL=[],P=(s)=>FONTS[6].layout(s).positions.reduce((n,p)=>n+p.xAdvance,0)*.027;
  Y.forEach((y,i)=>{const a=[-122,-160,160,122][i]*Math.PI/180,ex=Math.cos(a),ey=Math.sin(a);
   for(const sd of [1,-1]){const t=sd===1?Lf[i]:Rt[i],w=P(t);o+=T(sd===1?48:782,y+9,t,{size:27,w:6,fill:c.text,a:sd===1?'start':'end'});
    const X=v=>r1(sd===1?v:830-v),sx=48+w+14,kl=i%3?26:62,gx=cx+ex*(r+9),gy=cy+ey*(r+9),kx=cx+ex*(r+9+kl),ky=cy+ey*(r+9+kl);
    o+=L(`M${X(sx)} ${y}C${X(sx+(i%3?20:36))} ${y} ${X(kx)} ${r1(ky)} ${X(gx)} ${r1(gy)}`,{s:c.metal,w:2});
    const tx=-ey*13,ty=ex*13;o+=L(`M${X(gx+tx)} ${r1(gy+ty)}L${X(gx-tx)} ${r1(gy-ty)}`,{s:c.text,w:5});}});
  o+=C(cx,cy,r,'none',{s:c.amber,w:1.6});
  o+=sheet(cx-27,cy-46,54,68,{d:'5 5',s:c.dim,empty:1,f:c.bg})+cross(cx,cy-6,9,c.crit)+T(cx,cy+52,'removed',{a:'middle'});
  o+=T(48,592,'ALASTOR checks these places, and checks them again after')+T(48,624,'a clean-up. Jobs set on the server itself, outside')+T(48,656,'WordPress, are beyond what a plugin can see.');
  return o;}};

A['alastor-incident-response']={h:620,t:'How ALASTOR handles an incident',
 d:'Three places. On your site, a suspicious file leaves a gap and the official file is put back in it. The suspicious file goes to the vault, encrypted, where it cannot run, and it can be restored from there. A record keeps the evidence, approval, change and result.',
 b(){let o=title('Every clean-up has a way back');
  o+=R(48,104,452,176,c.surface,{s:c.edge});o+=T(72,146,'Your site',{size:29,w:6,fill:c.text});
  for(const x of [76,160,244])o+=sheet(x,180,54,68);
  o+=sheet(384,180,54,68,{d:'5 5',s:c.dim,empty:1,f:c.bg});
  o+=sheet(664,180,54,68,{s:c.ok,ink:c.ok});o+=T(691,146,'Official file',{size:29,w:6,fill:c.text,a:'middle'});
  o+=L('M646 214H456',{s:c.ok,w:2.5})+arrow(454,214,'l',c.ok);o+=T(574,250,'put back',{a:'middle'});
  o+=R(48,402,452,176,c.surface,{s:c.metal,w:2.5})+R(56,410,436,160,'none',{s:c.edge,rx:6});
  o+=T(76,454,'Vault',{size:29,w:6,fill:c.text})+T(76,498,'The file is encrypted')+T(76,531,'and cannot run.');
  o+=sheet(384,454,54,68,{s:c.crit,ink:c.crit});
  o+=L('M398 262V386',{s:c.crit,w:2.5})+arrow(398,388,'d',c.crit);o+=L('M426 386V266',{s:c.metal,w:2.5,d:'6 7'})+arrow(426,264,'u');
  o+=T(378,350,'quarantine',{a:'end'})+T(446,350,'restore');
  o+=T(619,436,'The record',{size:29,w:6,fill:c.text});o+=L('M627 470V566',{s:c.edge,w:2});
  ['evidence','approval','change','result'].forEach((t,i)=>{const y=470+i*32;o+=C(627,y,6,c.metal)+T(649,y+8,t);});
  return o;}};

A['alastor-architecture']={h:660,t:'What stays on your site and what may leave it',
 d:'A closed boundary marks your server. Inside it ALASTOR reads files and the database, and keeps findings, the event log, recovery copies and settings. Three ways lead out: public sources, your inbox and your storage. There is no ALASTOR server.',
 b(){let o=title('Your data stays on your server');const bx=48,by=108,bw=440,bh=432,e=bx+bw,G3=[182,324,466];
  o+=R(bx,by,bw,bh,c.surface);let d=`M${e} ${G3[0]-20}V${by+10}a10 10 0 0 0 -10 -10H${bx+10}a10 10 0 0 0 -10 10V${by+bh-10}a10 10 0 0 0 10 10H${e-10}a10 10 0 0 0 10 -10V${G3[2]+20}`;
  d+=`M${e} ${G3[0]+20}V${G3[1]-20}M${e} ${G3[1]+20}V${G3[2]-20}`;o+=L(d,{s:c.metal,w:4});
  for(const g of G3)o+=L(`M${e-9} ${g-20}h18M${e-9} ${g+20}h18`,{s:c.metal,w:4});
  o+=T(76,154,'ALASTOR reads',{size:29,w:6,fill:c.text})+T(76,192,'files')+T(76,225,'the database');
  o+=T(76,372,'ALASTOR keeps',{size:29,w:6,fill:c.text})+T(76,410,'findings and events')+T(76,443,'recovery copies')+T(76,476,'settings')+T(76,509,'file records');
  o+=mark(305,276,84);
  o+=L('M160 242V298Q160 324 186 324H288',{s:c.dim,w:2.5})+arrow(290,324,'r',c.dim);
  o+=L(`M347 374V409Q347 435 321 435H276`,{s:c.dim,w:2.5})+arrow(274,435,'l',c.dim);
  o+=L(`M394 324H${e+44}`,{w:2,d:'2 8'})+L(`M394 306Q420 300 420 270V208Q420 182 446 182H${e+44}`,{w:2,d:'2 8'})+L(`M394 342Q420 348 420 378V440Q420 466 446 466H${e+44}`,{w:2,d:'2 8'});
  for(const g of G3)o+=arrow(e+52,g,'r');
  [['Public sources','file checks and','known weaknesses'],['Your inbox','alerts and reports'],['Your storage','backup copies']].forEach(([a,b,b2],i)=>{const y=G3[i];o+=T(556,y+(b2?-8:4),a,{size:29,w:6,fill:c.text})+T(556,y+(b2?26:38),b)+(b2?T(556,y+58,b2):'');});
  o+=horizon(48,782,572,415);
  o+=T(48,618,'There is no ALASTOR server. You decide what may leave.',{fill:c.text});
  return o;}};

A['alastor-installation']={h:590,t:'Installing ALASTOR in four steps',
 d:'Four steps going down a staircase. One: download the ZIP file. Two: upload it in WordPress from the Plugins screen. Three: activate it, with no account or licence key. Four: run the first scan.',
 b(){let o=title('Four steps, no sign-up');const S=[['Download ALASTOR','one file, nothing to unpack'],['Upload it in WordPress','from the Plugins screen, as a ZIP'],['Activate it','no account, no licence key'],['Run the first scan','then read what it found']];
  const x0=48,y0=116,sx=78,sy=98;let d=`M${x0} ${y0}`;
  S.forEach(([a,b],i)=>{const x=x0+i*sx,y=y0+i*sy;d+=`${i?`H${x}`:''}V${y+sy}`;o+=T(x+24,y+66,String(i+1),{size:62,w:5,fill:i===3?c.text:c.dim})+T(x+82,y+40,a,{size:30,w:6,fill:c.text})+T(x+82,y+74,b);});
  o+=L(d,{s:c.metal,w:3});o+=horizon(48,782,y0+4*sy,x0+3*sx+120);
  o+=T(48,554,'Needs WordPress 6.5 and PHP 8.2, or newer.');return o;}};

A['alastor-free-open']={h:630,t:'ALASTOR is free and open source',
 d:'The word Free, next to three crossed-out things: a paid version, an account and tracking. Below a line of light, four linked rings stand for the freedoms of the licence, GPL 2.0 or later: use, study, change and share.',
 b(){let o=T(42,216,'Free',{size:176,w:6,fill:c.text});o+=T(48,268,'every feature, every site');
  const ic=[L('M3 9h38v26H3zM3 17h38',{w:2.4}),C(22,14,8,'none',{s:c.metal,w:2.4})+L('M6 39c1-10 8-14 16-14s15 4 16 14',{w:2.4}),L('M22 41C12 29 8 23 8 17a14 14 0 0 1 28 0c0 6-4 12-14 24z',{w:2.4})+C(22,17,5,'none',{s:c.metal,w:2.4})];
  ['No paid version','No account','No tracking'].forEach((t,i)=>{const y=88+i*72;o+=G(478,y-22,1,ic[i]+L('M4 40L40 4',{s:c.bg,w:8})+L('M4 40L40 4',{s:c.crit,w:3}))+T(544,y+10,t,{size:30,w:6,fill:c.text});});
  o+=horizon(48,782,310,415);
  o+=T(48,366,'Open source under the GPL: you may',{size:30,w:6,fill:c.text});
  ['use it','study it','change it','share it'].forEach((t,i)=>{const x=148+i*178;o+=C(x,494,100,'none',{s:c.metal,w:2.5});});
  ['use it','study it','change it','share it'].forEach((t,i)=>{o+=T(148+i*178,503,t,{size:28,w:5,fill:c.text,a:'middle'});});
  return o;}};

const esc=s=>s.replace(/&/g,'&amp;');const only=process.argv[2];
for(const [n,a] of Object.entries(A)){ if(only&&!n.includes(only))continue; for(const th of ['dark','light']){c=TH[th];defs=[];used=new Set();boxes=[];H=a.h;hz=0;cur=n+'/'+th;
  const b=a.b();
  const svg=`<svg xmlns="http://www.w3.org/2000/svg" width="${VW}" height="${H}" viewBox="0 0 ${VW} ${H}" role="img" aria-labelledby="t d">\n<!-- Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later -->\n<title id="t">${esc(a.t)}</title>\n<desc id="d">${esc(a.d)}</desc>\n<defs>${defs.join('')}</defs>\n<rect x=".75" y=".75" width="${VW-1.5}" height="${H-1.5}" rx="10" fill="${c.bg}" stroke="${c.line}" stroke-width="1.5"/>\n${b.replace(/></g,'>\n<').replace(/\n(<use)/g,'$1').replace(/(\/>)\n<\/g>/g,'$1</g>')}\n</svg>\n`;
  fs.writeFileSync(OUT+n+(th==='light'?'-light':'')+'.svg',svg);console.log(cur,(svg.length/1024).toFixed(1)+' KB');}}
console.log([...new Set(warn)].join('\n')||'no text problems');
