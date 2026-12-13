import 'dotenv/config';
import mongoose from 'mongoose';
import User from './models/User.js';
import UserCode from './models/UserCode.js';
import Room from './models/Room.js';
import Message from './models/Message.js';
import Audit from './models/Audit.js';
import Session from './models/Session.js';
import {migrateContactIndexes} from './contactIndexes.js';
export async function connectDB(){if(!process.env.MONGODB_URI)throw new Error('Set MONGODB_URI in backend/.env');await mongoose.connect(process.env.MONGODB_URI,{serverSelectionTimeoutMS:10000});await Promise.all([User,UserCode,Room,Message,Session,Audit].map(m=>m.init()));await migrateContactIndexes(User.collection);console.log('MongoDB connected; collection indexes ready');}
