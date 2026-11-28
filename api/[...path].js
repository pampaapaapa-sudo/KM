const crypto = require('crypto');
const base = () => process.env.SUPABASE_URL + '/rest/v1/';
function headers(){return {'apikey':process.env.SUPABASE_SERVICE_ROLE_KEY,'Authorization':'Bearer '+process.env.SUPABASE_SERVICE_ROLE_KEY,'Content-Type':'application/json','Prefer':'return=representation'}}
async function db(table, query='', options={}){
  const r=await fetch(base()+table+query,{...options,headers:{...headers(),...(options.headers||{})}});
  const t=await r.text(); let d; try{d=t?JSON.parse(t):null}catch{d=t}
  if(!r.ok) throw new Error(typeof d==='string'?d:(d?.message||'Database request failed'));
  return d;
}
const hash=s=>crypto.createHash('sha256').update(s).digest('hex');
function admin(req){return !!process.env.KOMSIYO_ADMIN_PASSWORD && req.headers['x-admin-key']===process.env.KOMSIYO_ADMIN_PASSWORD}
async function validToken(token){if(!token)return false;const rows=await db('customer_links',`?token_hash=eq.${hash(token)}&revoked=eq.false&expires_at=gt.${encodeURIComponent(new Date().toISOString())}&select=id`);return rows.length>0}
module.exports=async(req,res)=>{
  res.setHeader('Cache-Control','no-store');
  try{
    if(!process.env.SUPABASE_URL||!process.env.SUPABASE_SERVICE_ROLE_KEY||!process.env.KOMSIYO_ADMIN_PASSWORD) return res.status(503).json({error:'سرور هنوز پیکربندی نشده؛ متغیرهای محیطی Supabase و رمز مدیر را تنظیم کنید.'});
    const path=(req.url.split('?')[0].replace(/^\/api\/?/,''));
    if(path==='state'&&req.method==='GET'){
      const token=new URL(req.url,'https://local.invalid').searchParams.get('token');
      if(!admin(req)&&!(await validToken(token)))return res.status(401).json({error:'دسترسی غیرمجاز یا لینک منقضی شده است.'});
      const rows=await db('app_state','?id=eq.1&select=config');
      const orders=await db('orders','?select=payload&order=created_at.asc');
      return res.status(200).json({config:rows[0]?.config||{},orders:orders.map(x=>x.payload)});
    }
    if(path==='state'&&req.method==='PUT'){
      if(!admin(req))return res.status(401).json({error:'رمز مدیر معتبر نیست.'});
      const config=req.body?.config||{};
      const rows=await db('app_state','?id=eq.1',{method:'PATCH',body:JSON.stringify({config,updated_at:new Date().toISOString()})});
      return res.status(200).json({ok:true});
    }
    if(path==='links'&&req.method==='POST'){
      if(!admin(req))return res.status(401).json({error:'رمز مدیر معتبر نیست.'});
      const minutes=Math.min(1440,Math.max(1,Number(req.body?.minutes)||30));
      const token=crypto.randomBytes(32).toString('base64url');
      const expires=new Date(Date.now()+minutes*60000);
      await db('customer_links','',{method:'POST',body:JSON.stringify({token_hash:hash(token),expires_at:expires.toISOString()})});
      const origin=req.headers.origin||`https://${req.headers.host}`;
      return res.status(201).json({link:{token,url:origin+'/#customer='+encodeURIComponent(token),created:Date.now(),expires:expires.getTime(),revoked:false}});
    }
    if(path==='links'&&req.method==='DELETE'){
      if(!admin(req))return res.status(401).json({error:'رمز مدیر معتبر نیست.'});
      const token=req.body?.token;if(!token)return res.status(400).json({error:'توکن ارسال نشده.'});
      await db('customer_links',`?token_hash=eq.${hash(token)}`,{method:'PATCH',body:JSON.stringify({revoked:true})});
      return res.status(200).json({ok:true});
    }
    if(path==='orders'&&req.method==='GET'){
      if(!admin(req))return res.status(401).json({error:'رمز مدیر معتبر نیست.'});
      const rows=await db('orders','?select=payload&order=created_at.asc');
      return res.status(200).json({orders:rows.map(x=>x.payload)});
    }
    if(path==='orders'&&req.method==='POST'){
      const token=req.headers['x-customer-token'];if(!(await validToken(token)))return res.status(401).json({error:'لینک سفارش منقضی یا لغو شده است.'});
      const o=req.body?.order;if(!o?.id||!Array.isArray(o.items)||!o.items.length)return res.status(400).json({error:'اطلاعات سفارش کامل نیست.'});
      // Recalculate price and duration from the current server-side catalog; never trust client totals.
      const state=(await db('app_state','?id=eq.1&select=config'))[0]?.config||{};
      const catalog=state.services||[];let subtotal=0,duration=0,complexity=0;const items=[];
      for(const item of o.items){const s=catalog.find(x=>x.id===item.id);if(!s)return res.status(400).json({error:'یکی از خدمات انتخاب‌شده دیگر فعال نیست.'});subtotal+=Number(s.price)||0;duration+=Number(s.duration)||0;complexity+=Number(s.complexity)||0;items.push({id:s.id,name:s.name,price:Number(s.price)||0});}
      const rule=(state.discounts||[]).filter(d=>d.active&&subtotal>=Number(d.threshold)).sort((a,b)=>Number(b.discount)-Number(a.discount))[0];
      const discount=rule?Math.min(subtotal,Number(rule.discount)||0):0;
      const clean={...o,items,sub:subtotal,discount,total:subtotal-discount,duration,complex:Math.min(100,complexity),created:Date.now(),status:'new'};
      await db('orders','',{method:'POST',body:JSON.stringify({id:clean.id,payload:clean,status:'new',duration,created_at:new Date().toISOString()})});
      return res.status(201).json({order:clean});
    }
    if(path==='orders'&&req.method==='PATCH'){
      if(!admin(req))return res.status(401).json({error:'رمز مدیر معتبر نیست.'});
      const {id,status}=req.body||{};if(!id||!['new','pending','in progress','waiting','completed','cancelled'].includes(status))return res.status(400).json({error:'وضعیت سفارش نامعتبر است.'});
      const rows=await db('orders',`?id=eq.${encodeURIComponent(id)}&select=payload`);if(!rows.length)return res.status(404).json({error:'سفارش پیدا نشد.'});
      const payload={...rows[0].payload,status};await db('orders',`?id=eq.${encodeURIComponent(id)}`,{method:'PATCH',body:JSON.stringify({payload,status})});
      return res.status(200).json({ok:true});
    }
    return res.status(404).json({error:'مسیر API پیدا نشد.'});
  }catch(e){console.error(e);return res.status(500).json({error:'خطای سرور: '+e.message});}
};
