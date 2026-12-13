// MongoDB 5+ permits unique sparse and unique non-sparse indexes on the same
// key pattern. Verify the replacement before dropping only the old generated
// index. No account documents are deleted or rewritten.
export async function migrateContactIndexes(collection){
 const indexes=await collection.indexes();
 for(const field of ['email','phone']){
  const single=i=>Object.keys(i.key).length===1&&i.key[field]===1;
  const replacement=indexes.find(i=>i.name===`${field}_unique_present`&&single(i)&&i.unique===true&&i.sparse===true);
  if(!replacement)throw new Error(`Contact index migration: replacement ${field} index missing; refusing to drop legacy index`);
 }
 for(const field of ['email','phone']){
  const legacy=indexes.find(i=>i.name===`${field}_1`&&Object.keys(i.key).length===1&&i.key[field]===1&&i.unique===true&&!i.sparse&&!i.partialFilterExpression);
  if(legacy){try{await collection.dropIndex(legacy.name);}catch(e){if(e.code!==27&&e.codeName!=='IndexNotFound')throw new Error(`Contact index migration: cannot drop ${legacy.name}; check database index permissions`);}}
 }
 // Refuse to start if any other non-sparse unique single-contact index remains.
 const remaining=await collection.indexes();
 for(const field of ['email','phone']){
  if(remaining.some(i=>Object.keys(i.key).length===1&&i.key[field]===1&&i.unique===true&&!i.sparse&&!i.partialFilterExpression))throw new Error(`Contact index migration: custom unique ${field} index prevents optional contacts; review it before starting`);
 }
}
