import mongoose from 'mongoose';
const schema=new mongoose.Schema({jti:{type:String,required:true,unique:true},userId:{type:mongoose.Schema.Types.ObjectId,ref:'User',required:true},expiresAt:{type:Date,required:true},createdAt:{type:Date,default:Date.now},device:{type:String,default:''}});
schema.index({expiresAt:1},{expireAfterSeconds:0});
export default mongoose.model('Session',schema,'sessions');
