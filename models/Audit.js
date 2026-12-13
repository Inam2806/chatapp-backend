import mongoose from 'mongoose';
const schema=new mongoose.Schema({actor:{type:mongoose.Schema.Types.ObjectId,ref:'User',required:true},action:{type:String,required:true},target:{type:String,required:true}},{timestamps:true});
schema.index({createdAt:-1});
export default mongoose.model('Audit',schema,'auditlogs');
