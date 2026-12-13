import mongoose from 'mongoose';
const schema = new mongoose.Schema({
  name:{type:String,required:true,trim:true,maxlength:60},
  email:{type:String,lowercase:true,trim:true},
  phone:{type:String},
  password:{type:String,required:true,select:false},
  role:{type:String,enum:['user','admin'],default:'user'},
  username:{type:String,lowercase:true,trim:true},
  status:{type:String,enum:['active','blocked'],default:'active'},
  blockedUsers:[{type:mongoose.Schema.Types.ObjectId,ref:'User'}],
  bio:{type:String,default:''},
  avatar_type:String, avatar_version:Number,
  avatar_data:{type:Buffer,select:false}
},{timestamps:true});
// Each provided contact is unique; accounts may omit either one.
schema.index({username:1},{unique:true,sparse:true,name:'username_unique_present'});
schema.index({email:1},{unique:true,sparse:true,name:'email_unique_present'});
schema.index({phone:1},{unique:true,sparse:true,name:'phone_unique_present'});
schema.pre('validate',function(){if(!this.email&&!this.phone)this.invalidate('email','An email or mobile number is required');});
export default mongoose.model('User',schema,'users');
