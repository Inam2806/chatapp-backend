import {createHash,randomBytes} from 'node:crypto';
export const clean=(x,n=100)=>typeof x==='string'?x.trim().slice(0,n):'';
export const emailOf=x=>clean(x,254).toLowerCase();
export const validEmail=x=>/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(x);
export function phoneOf(x){let p=typeof x==='string'?x.trim().replace(/[\s()-]/g,''):'';if(/^\d{10}$/.test(p))p='+91'+p;return /^\+[1-9]\d{7,14}$/.test(p)?p:'';}
export const validPassword=x=>typeof x==='string'&&x.length>=8&&Buffer.byteLength(x,'utf8')<=72;
export const hashCode=x=>createHash('sha256').update(x).digest('hex');
export const newCode=()=>randomBytes(12).toString('hex').toUpperCase();
export const normalCode=x=>clean(x,80).toUpperCase().replace(/[\s-]/g,'');

// Shared contact validation: omit absent fields rather than storing empty strings.
export function invitationRecipient(rawEmail,rawPhone){
  if((rawEmail!=null&&typeof rawEmail!=='string')||(rawPhone!=null&&typeof rawPhone!=='string'))return null;
  const email=emailOf(rawEmail),phone=phoneOf(rawPhone);
  if((rawEmail?.trim()&&(!validEmail(email)||rawEmail.trim().length>254))||(rawPhone?.trim()&&!phone)||(!email&&!phone))return null;
  return {...(email?{email}:{}),...(phone?{phone}:{})};
}
// One supplied contact must match. If a second contact is provided and the
// invitation also assigns that field, it must match too. Missing contacts are
// never compared to missing invitation fields (legacy unrestricted codes fail).
export function invitationMatch(email,phone){
  const contacts=Object.entries({email,phone}).filter(([,value])=>Boolean(value));
  if(!contacts.length)return {_id:{$exists:false}};
  return {$and:[
    {$or:contacts.map(([field,value])=>({[field]:value}))},
    ...contacts.map(([field,value])=>({$or:[{[field]:{$exists:false}},{[field]:null},{[field]:value}]}))
  ]};
}

export function usernameOf(value){if(typeof value!=='string')return '';const v=value.trim().toLowerCase();return /^[a-z0-9_]{3,24}$/.test(v)?v:'';}
