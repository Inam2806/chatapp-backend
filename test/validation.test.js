import test from 'node:test';
import assert from 'node:assert/strict';
import {phoneOf,emailOf,validEmail,validPassword,newCode,normalCode,hashCode,invitationRecipient,invitationMatch,usernameOf} from '../validation.js';
test('normalize Indian and international mobile numbers',()=>{assert.equal(phoneOf('98765 43210'),'+919876543210');assert.equal(phoneOf('+1 (415) 555-0100'),'+14155550100');assert.equal(phoneOf('123'),'');});
test('normalize email and reject invalid email',()=>{assert.equal(emailOf(' Test@Example.COM '),'test@example.com');assert.equal(validEmail('test@example.com'),true);assert.equal(validEmail('test@example'),false);});
test('bcrypt password length validated by bytes',()=>{assert.equal(validPassword('password123'),true);assert.equal(validPassword('short'),false);assert.equal(validPassword('a'.repeat(73)),false);assert.equal(validPassword('😀'.repeat(20)),false);});
test('random code format and stable normalization',()=>{const c=newCode();assert.match(c,/^[0-9A-F]{24}$/);assert.notEqual(c,newCode());assert.equal(hashCode(normalCode(c.toLowerCase())),hashCode(c));});

test('invitation requires at least one valid assigned contact',()=>{
 assert.equal(invitationRecipient('', ''),null);
 assert.equal(invitationRecipient(undefined,undefined),null);
 assert.equal(invitationRecipient('bad-email','9876543210'),null);
 assert.equal(invitationRecipient('user@gmail.com','123'),null);
 assert.equal(invitationRecipient({},'9876543210'),null);
 assert.deepEqual(invitationRecipient(' User@GMAIL.COM ',' '),{email:'user@gmail.com'});
 assert.deepEqual(invitationRecipient('', '98765 43210'),{phone:'+919876543210'});
 assert.deepEqual(invitationRecipient('user@gmail.com','9876543210'),{email:'user@gmail.com',phone:'+919876543210'});
});
test('invitation filter rejects unmatched or entirely unassigned contacts',()=>{
 const query=invitationMatch('user@gmail.com','+919876543210');
 // Evaluate the generated filter for the operators used by this helper.
 function matches(doc,filter){return Object.entries(filter).every(([k,v])=>k==='$and'?v.every(x=>matches(doc,x)):k==='$or'?v.some(x=>matches(doc,x)):v===null?doc[k]==null:typeof v==='object'?Object.hasOwn(doc,k)===v.$exists:doc[k]===v);}
 assert.equal(matches({},query),false);
 assert.equal(matches({email:null,phone:null},query),false);
 assert.equal(matches({email:'user@gmail.com'},query),true);
 assert.equal(matches({phone:'+919876543210'},query),true);
 assert.equal(matches({email:'user@gmail.com',phone:'+919876543210'},query),true);
 assert.equal(matches({email:'user@gmail.com',phone:'+919999999999'},query),false);
 assert.equal(matches({email:'other@gmail.com',phone:'+919876543210'},query),false);
});

test('registration accepts email only or phone only, not both missing',()=>{
 assert.deepEqual(invitationRecipient('Only@GMAIL.COM',undefined),{email:'only@gmail.com'});
 assert.deepEqual(invitationRecipient(undefined,'9876543210'),{phone:'+919876543210'});
 assert.equal(invitationRecipient('',''),null);
});
test('one matching supplied contact is enough even when invitation assigns both',()=>{
 function matches(doc,filter){return Object.entries(filter).every(([k,v])=>k==='$and'?v.every(x=>matches(doc,x)):k==='$or'?v.some(x=>matches(doc,x)):v===null?doc[k]==null:typeof v==='object'?Object.hasOwn(doc,k)===v.$exists:doc[k]===v);}
 const email=invitationMatch('u@example.com',undefined),phone=invitationMatch(undefined,'+919876543210');
 const both={email:'u@example.com',phone:'+919876543210'};
 assert.equal(matches(both,email),true);
 assert.equal(matches(both,phone),true);
 assert.equal(matches({phone:'+919876543210'},email),false);
 assert.equal(matches({email:'u@example.com'},phone),false);
 assert.equal(matches({},email),false);
 assert.equal(matches({email:null,phone:null},phone),false);
 assert.equal(matches({_id:1},invitationMatch(undefined,undefined)),false);
});

test('public username normalizes case and rejects private contact formats',()=>{assert.equal(usernameOf('  Inam_01 '),'inam_01');assert.equal(usernameOf('a@b.com'),'');assert.equal(usernameOf('a b'),'');assert.equal(usernameOf('ab'),'');assert.equal(usernameOf('a'.repeat(25)),'');assert.equal(usernameOf({}),'');});
