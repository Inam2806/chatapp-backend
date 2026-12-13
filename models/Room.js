import mongoose from 'mongoose';
const member=new mongoose.Schema({userId:{type:mongoose.Schema.Types.ObjectId,ref:'User',required:true},role:{type:String,enum:['owner','admin','member'],default:'member'},lastReadAt:{type:Number,default:0},lastReadId:{type:mongoose.Schema.Types.ObjectId}},{_id:false});
const schema=new mongoose.Schema({name:{type:String,required:true},description:{type:String,default:''},kind:{type:String,enum:['direct','group'],required:true},owner:{type:mongoose.Schema.Types.ObjectId,ref:'User',required:true},directKey:{type:String,unique:true,sparse:true},members:[member],created:{type:Number,default:Date.now}});
schema.index({'members.userId':1});
export default mongoose.model('Room',schema,'rooms');
