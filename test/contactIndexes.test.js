import test from 'node:test';
import assert from 'node:assert/strict';
import {migrateContactIndexes} from '../contactIndexes.js';
const index=(field,name,sparse=false)=>({name,key:{[field]:1},unique:true,...(sparse?{sparse:true}:{})});
function mock(initial){let indexes=[...initial],dropped=[];return {dropped,indexes:async()=>[...indexes],dropIndex:async name=>{dropped.push(name);indexes=indexes.filter(i=>i.name!==name);}};}
const legacy=[index('email','email_1'),index('phone','phone_1')];
const replacement=[index('email','email_unique_present',true),index('phone','phone_unique_present',true)];
test('migration drops only old contact indexes after both replacements exist',async()=>{const db=mock([...legacy,...replacement,{name:'unrelated',key:{name:1}}]);await migrateContactIndexes(db);assert.deepEqual(db.dropped,['email_1','phone_1']);assert.ok((await db.indexes()).some(i=>i.name==='unrelated'));await migrateContactIndexes(db);assert.equal(db.dropped.length,2);});
test('migration refuses to drop indexes if replacement missing',async()=>{const db=mock([...legacy,replacement[0]]);await assert.rejects(migrateContactIndexes(db),/replacement phone index missing/);assert.deepEqual(db.dropped,[]);});
test('migration does not drop custom indexes automatically',async()=>{const db=mock([...replacement,index('email','custom_email')]);await assert.rejects(migrateContactIndexes(db),/custom unique email/);assert.deepEqual(db.dropped,[]);});
