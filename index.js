const {onCall,HttpsError}=require('firebase-functions/v2/https');
const admin=require('firebase-admin'),crypto=require('crypto');
admin.initializeApp();
const db=admin.firestore(),au=admin.auth(),FV=admin.firestore.FieldValue;
const PROMO='BURMALDA',PLUSH={e:'🧸',g:'plush',n:'Плюшевый шляпник'},PRICE={plush:1500};
const fail=(m,c='failed-precondition')=>{throw new HttpsError(c,m)};
const mail=u=>u+'@login.sligyagramm.invalid';
const sha=s=>crypto.createHash('sha256').update(String(s)).digest('hex');
const name=v=>{const u=String(v||'').trim().toLowerCase().replace(/^@/,'');if(!/^[a-z0-9_]{3,20}$/.test(u))fail('Неверный логин');return u};
const me=r=>(r.auth&&r.auth.token.login)||fail('Войдите в аккаунт','unauthenticated');
const full=r=>{const u=me(r);if(r.auth.token.guest)fail('Нужен аккаунт с паролем');return u};
const owns=(a,d)=>!!d&&(a.uid===d||a.uid===sha(d));
const byMail=e=>au.getUserByEmail(e).catch(x=>{if(x.code==='auth/user-not-found')return null;throw x});
const fn=h=>onCall({maxInstances:10},h);

async function limit(u){
  const ref=db.doc('limits/'+u);
  await db.runTransaction(async t=>{
    const d=(await t.get(ref)).data(),now=Date.now(),x=d&&now-d.from<9e5?d:{from:now,n:0};
    if(x.n>=10)fail('Слишком много попыток. Подождите 15 минут','resource-exhausted');
    t.set(ref,{from:x.from,n:x.n+1});
  });
}
// register: новый аккаунт; migrate: перенос старого по прежнему паролю
exports.account=fn(async r=>{
  const {password:p,mode,device}=r.data||{},u=name(r.data&&r.data.login);
  if(typeof p!=='string'||p.length<6||p.length>128)fail('Пароль: 6–128 символов');
  await limit(u);
  const ref=db.doc('accounts/'+u),a=(await ref.get()).data(),c=(await db.doc('creds/'+u).get()).data();
  const old=await byMail(mail(u));
  if(old&&old.customClaims&&old.customClaims.login===u)fail(mode==='register'?'Этот юз уже занят':'Неверный пароль');
  if(mode==='register'){
    if(a&&!(a.guest&&owns(a,device)))fail('Этот юз уже занят');
    if(c)fail('Этот юз уже занят');
    if(!a&&u.includes('__'))fail('Нельзя два знака _ подряд');
  }else{
    if(!a||!c)fail('Неверный логин или пароль');
    const h=crypto.pbkdf2Sync(p,c.salt,100000,32,'sha256').toString('base64');
    if(h!==c.h)fail('Неверный пароль');
  }
  if(old)await au.deleteUser(old.uid); // почту заняли в обход сервера
  const user=await au.createUser({email:mail(u),password:p}).catch(()=>fail('Этот юз уже занят'));
  await au.setCustomUserClaims(user.uid,{login:u});
  await ref.set({uname:u,guest:false,authUid:user.uid,ts:(a&&a.ts)||Date.now()},{merge:true});
  return {ok:true};
});
exports.guest=fn(async r=>{
  if(!r.auth||r.auth.token.firebase.sign_in_provider!=='anonymous')fail('Нужен гостевой вход');
  const u=name(r.data.login),d=String(r.data.device||''),ref=db.doc('accounts/'+u);
  if(d.length<8)fail('Неверное устройство');
  await db.runTransaction(async t=>{
    const a=(await t.get(ref)).data();
    if(a&&!(a.guest&&(a.authUid===r.auth.uid||owns(a,d))))fail('Этот юз уже занят');
    if(!a&&u.includes('__'))fail('Нельзя два знака _ подряд');
    t.set(ref,{uname:u,guest:true,authUid:r.auth.uid,uid:sha(d),ts:(a&&a.ts)||Date.now()},{merge:true});
  });
  await au.setCustomUserClaims(r.auth.uid,{login:u,guest:true});
  return {ok:true};
});

const wallet=u=>db.doc('wallets/'+u);
const log=(t,u,delta,note,id)=>t.set(id?wallet(u).collection('tx').doc(id):wallet(u).collection('tx').doc(),{delta,note,ts:Date.now()});
exports.redeem=fn(async r=>{
  const u=full(r),code=String(r.data.code||'').trim().toUpperCase();
  if(!/^[A-Z0-9_-]{3,32}$/.test(code))fail('Промокод не найден');
  const pr=db.doc('promos/'+code),mk=pr.collection('users').doc(u),acc=db.doc('accounts/'+u);
  return db.runTransaction(async t=>{
    const [p,m,a,w]=await t.getAll(pr,mk,acc,wallet(u));
    if(m.exists||(w.data()||{}).lastPromo===code)fail('Вы уже активировали этот промокод');
    const d=p.data()||(code===PROMO?{code,stars:1000,max:0,used:0}:fail('Промокод не найден'));
    if(d.off)fail('Промокод отключён');
    if(d.exp&&Date.now()>d.exp)fail('Срок промокода истёк');
    if(d.max&&(d.used||0)>=d.max)fail('Промокод закончился');
    const got=code===PROMO?1000:d.stars;
    t.set(pr,{...d,used:(d.used||0)+1});
    t.set(mk,{ts:Date.now()});
    t.set(wallet(u),{bal:FV.increment(got),lastPromo:code},{merge:true});
    log(t,u,got,'Промокод '+code);
    if(code===PROMO&&!((a.data()||{}).gifts||[]).some(g=>g&&g.src===PROMO))
      t.update(acc,{gifts:FV.arrayUnion({...PLUSH,from:'sligyagramm',src:PROMO,ts:Date.now()})});
    return {got};
  });
});
async function pay(r,cost,gid){
  const u=full(r),to=name(r.data.to),rid=String(r.data.rid||'');
  if(!/^[\w-]{8,64}$/.test(rid))fail('Неверный запрос');
  if(to===u)fail('Нельзя отправить себе');
  await db.runTransaction(async t=>{
    const ref=wallet(u).collection('tx').doc(rid);
    const [done,w,a]=await t.getAll(ref,wallet(u),db.doc('accounts/'+to));
    if(done.exists)return;
    if(!a.exists||a.data().guest)fail('Получатель не найден');
    if(((w.data()||{}).bal||0)<cost)fail('Не хватает звёзд');
    const ts=Date.now();
    t.set(wallet(u),{bal:FV.increment(-cost)},{merge:true});
    log(t,u,-cost,(gid?'Подарок для @':'Звёзды для @')+to,rid);
    if(!gid){t.set(wallet(to),{bal:FV.increment(cost)},{merge:true});log(t,to,cost,'Звёзды от @'+u);return}
    t.update(a.ref,{gifts:FV.arrayUnion({...PLUSH,from:u,ts})});
    t.set(wallet(to),{lastGift:{id:rid,gid,n:PLUSH.n,from:u}},{merge:true});
    if(r.data.chat){
      const dm=db.doc('dms/'+[u,to].sort().join('__'));
      t.set(dm,{members:[u,to],last:'🎁 '+PLUSH.n,by:u,ts},{merge:true});
      t.set(dm.collection('msgs').doc(rid),{from:u,text:'',ts,gift:{gid,n:PLUSH.n}});
    }
  });
  return {ok:true};
}
exports.buyGift=fn(r=>pay(r,PRICE[r.data.gid]||fail('Нет такого подарка'),r.data.gid));
exports.sendStars=fn(r=>{const n=r.data.n;if(!Number.isInteger(n)||n<1||n>1e6)fail('Неверная сумма');return pay(r,n)});
exports.emojiGift=fn(async r=>{
  const u=me(r),to=name(r.data.to),e=String(r.data.e||'');
  if(!e||e.length>16||e===PLUSH.e)fail('Неверный подарок');
  await db.doc('accounts/'+to).update({gifts:FV.arrayUnion({e,from:u,ts:Date.now()})});
  return {ok:true};
});
const adm=async r=>{const u=full(r);if(!((await wallet(u).get()).data()||{}).admin)fail('Только администратор','permission-denied')};
exports.promoList=fn(async r=>{await adm(r);return {list:(await db.collection('promos').get()).docs.map(d=>({...d.data(),code:d.id}))}});
exports.promoSave=fn(async r=>{
  await adm(r);
  const {stars,max,exp,off}=r.data,code=String(r.data.code||'').trim().toUpperCase();
  if(!/^[A-Z0-9_-]{3,32}$/.test(code)||!Number.isInteger(stars)||stars<1||stars>1e6)fail('Проверьте код и сумму');
  await db.doc('promos/'+code).set({code,stars,max:Number(max)||0,exp:Number(exp)||0,off:!!off},{merge:true});
  return {ok:true};
});
