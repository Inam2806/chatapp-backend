import 'dotenv/config';
import mongoose from 'mongoose';
import bcrypt from 'bcryptjs';
import User from './models/User.js';
import {connectDB} from './db.js';
import {clean,emailOf,validEmail,phoneOf,validPassword} from './validation.js';
try{
 const name=clean(process.env.ADMIN_NAME,60),email=emailOf(process.env.ADMIN_EMAIL),phone=phoneOf(process.env.ADMIN_PHONE),password=process.env.ADMIN_PASSWORD;
 if(name.length<2||!validEmail(email)||!phone||!validPassword(password))throw new Error('Set ADMIN_NAME, ADMIN_EMAIL, ADMIN_PHONE and ADMIN_PASSWORD (8–72 bytes) in backend/.env temporarily');
 await connectDB();
 if(await User.exists({role:'admin'}))throw new Error('An admin already exists; refusing to create another automatically');
 await User.create({name,email,phone,password:await bcrypt.hash(password,12),role:'admin'});
 console.log('Admin created. Remove ADMIN_* entries from .env and sign in normally.');
}catch(e){console.error(e.code===11000?'Email or mobile already registered':e.message);process.exitCode=1;}finally{await mongoose.disconnect();}
