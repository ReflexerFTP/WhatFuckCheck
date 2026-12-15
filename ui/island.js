// Isometric terrain drawn locally. Each column has a top face and two shaded sides.
(() => {
const svg=document.getElementById('island');
let seed=173;
const random=()=>((seed=seed*16807%2147483647)/2147483647);
const project=(x,y,z)=>[238+(x-y)*15,88+(x+y)*7.4-z*16];
const pt=(x,y,z)=>project(x,y,z).join(',');
let out='<defs><radialGradient id="glow"><stop stop-color="#8054ff" stop-opacity=".5"/><stop offset="1" stop-color="#8054ff" stop-opacity="0"/></radialGradient><linearGradient id="beam" x2="0" y2="1"><stop stop-color="#ae94ff" stop-opacity=".04"/><stop offset="1" stop-color="#a08bff" stop-opacity=".38"/></linearGradient></defs><ellipse cx="235" cy="148" rx="223" ry="155" fill="url(#glow)"/>';
for(let i=-16;i<=24;i++)out+='<path d="M'+pt(i,-15,-3)+' L'+pt(i,28,-3)+' M'+pt(-15,i,-3)+' L'+pt(28,i,-3)+'" stroke="#af98fb" opacity=".11"/>';
function face(points,color){out+='<polygon points="'+points.join(' ')+'" fill="'+color+'" stroke="'+color+'" stroke-width=".45"/>'}
function box(x,y,z,w,h,top,left,right){
 const a=pt(x,y,z),b=pt(x+w,y,z),c=pt(x+w,y+w,z),d=pt(x,y+w,z),e=pt(x+w,y+w,z-h);
 face([d,c,e,pt(x,y+w,z-h)],left);face([b,c,e,pt(x+w,y,z-h)],right);face([a,b,c,d],top)
}
const rock=['#55467e','#403565','#2b244a'],ore=['#b6fff1','#63daca','#348590'],gem=['#dccbff','#9b74fe','#7451dc'];
const tree=(x,y,z,s)=>{
 box(x-.15,y-.15,z+1.5*s,.35,1.5*s,'#9387bc','#695582','#423063');
 for(let i=0;i<4;i++){let w=(2.1-i*.46)*s;box(x-w/2,y-w/2,z+(1.75+i*.65)*s,w,.77*s,...[['#9568ed','#6a4ec4','#463389'],['#b28bff','#875ee6','#593faa'],['#c4a4ff','#9568ed','#694abc'],['#e1caff','#b583ff','#8964e7']][i])}
};
for(let i=0;i<58;i++){
 let x=40+random()*390,y=15+random()*245,k=random()*2+.7;
 out+='<rect x="'+x+'" y="'+y+'" width="'+k+'" height="'+k+'" fill="#d0bcff" opacity="'+random()+'"/>'
}
for(let n=0;n<19;n++)for(let x=0;x<10;x++){
 let y=n-x;if(y<0||y>=10||((x==0||x==9)&&(y==0||y==9)))continue;
 let river=(x===5||x===6)&&y>2||y===3&&x>=5;
 let z=river?0:((x<4&&y<6)?1.8:(x>6&&y<3)?1.6:.8);
 let layers=2+Math.floor(random()*2);
 for(let j=layers;j>=1;j--)box(x,y,z-j+.04,1,1,...(random()<.07?ore:random()<.5?rock:['#615282','#4c3b75','#36295d']));
 box(x,y,z-.19,1,.85,...rock);
 box(x,y,z,1,.29,...(river?['#78e6e2','#4fbcca','#52bdce']:random()>.5?gem:['#c9b0ff','#9971eb','#6947c0']));
 if(!river&&random()>.8)box(x+.28,y+.29,z+.25,.32,.25,...gem);
 if(x==2&&y==2||x==1&&y==5||x==7&&y==1||x==3&&y==6||x==8&&y==5)tree(x+.5,y+.5,z,x==2?1.35:x==7?1.12:.78);
}
for (const [x,y,z,w] of [[-2,5,2,.63],[4,12,2,.92],[12,4,3,.78],[9,-2,3,.55],[2,11,-2,.45],[-2,2,3,.5],[12,7,-1,.46]])box(x,y,z,w,w,...gem);
out+='<g id="plane"><polygon points="'+[pt(-.7,-.7,2.4),pt(10.7,-.7,2.4),pt(10.7,10.7,2.4),pt(-.7,10.7,2.4)].join(' ')+'" fill="url(#beam)" stroke="#d7c6ff" stroke-width="1.1"/><path d="M'+pt(-.7,10.7,2.4)+' L'+pt(10.7,10.7,2.4)+' L'+pt(10.7,-.7,2.4)+'" fill="none" stroke="#ecddff" stroke-width="2"/></g>';
svg.innerHTML=out;
})();
