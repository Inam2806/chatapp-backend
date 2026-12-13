import mongoose from 'mongoose';
const schema=new mongoose.Schema({
  room_id:{type:mongoose.Schema.Types.ObjectId,ref:'Room',required:true},
  user_id:{type:mongoose.Schema.Types.ObjectId,ref:'User',required:true},
  text:{type:String,default:'',maxlength:4000},
  created:{type:Number,default:Date.now},
  file_name:String,file_type:String,file_size:Number,
  file_data:{type:Buffer,select:false},
  likes:[{type:mongoose.Schema.Types.ObjectId,ref:'User'}]
});
schema.index({room_id:1,created:-1,_id:-1});
export default mongoose.model('Message',schema,'messages');
