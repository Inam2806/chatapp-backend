import mongoose from 'mongoose';
const schema = new mongoose.Schema({
  codeHash:{type:String,required:true,unique:true},
  label:{type:String,default:''},
  email:{type:String,lowercase:true,trim:true}, phone:{type:String,trim:true},
  createdBy:{type:mongoose.Schema.Types.ObjectId,ref:'User',required:true},
  usedBy:{type:mongoose.Schema.Types.ObjectId,ref:'User',default:null},
  usedAt:{type:Date,default:null},
  revoked:{type:Boolean,default:false},
  maxUses:{type:Number,default:1,enum:[1]},
  expiresAt:{type:Date,required:true}
},{timestamps:true});
schema.pre('validate',function(){if(!this.email&&!this.phone)this.invalidate('email','An assigned email or mobile number is required');});
export default mongoose.model('UserCode',schema,'usercodes');
