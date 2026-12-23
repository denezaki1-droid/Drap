require("dotenv").config();
const express=require("express"), helmet=require("helmet"), cookieParser=require("cookie-parser"), rateLimit=require("express-rate-limit"), multer=require("multer"), bcrypt=require("bcryptjs"), crypto=require("crypto"), nodemailer=require("nodemailer"), path=require("path"), fs=require("fs");
const Database=require("better-sqlite3");
const app=express(); app.use(helmet({contentSecurityPolicy:false})); app.use(express.json({limit:"1mb"})); app.use(cookieParser());
const ROOT=__dirname, DATA=path.join(ROOT,"data"), PRIVATE=path.join(DATA,"private"), PUBLIC=path.join(ROOT,"public");
fs.mkdirSync(PRIVATE,{recursive:true}); fs.mkdirSync(PUBLIC,{recursive:true});
const db=new Database(path.join(DATA,"drapiq.sqlite")); db.pragma("journal_mode=WAL");
db.exec(`CREATE TABLE IF NOT EXISTS products(id INTEGER PRIMARY KEY AUTOINCREMENT, ar TEXT NOT NULL, fr TEXT NOT NULL, da TEXT, df TEXT, price INTEGER NOT NULL, category TEXT, cover TEXT, file_path TEXT, active INTEGER DEFAULT 1, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS orders(id TEXT PRIMARY KEY, product_id INTEGER, email TEXT NOT NULL, method TEXT NOT NULL, proof_path TEXT NOT NULL, reference TEXT, status TEXT DEFAULT 'pending', created_at TEXT DEFAULT CURRENT_TIMESTAMP, approved_at TEXT, FOREIGN KEY(product_id) REFERENCES products(id));`);
const products=db.prepare("SELECT id,ar,fr,da,df,price,category,cover FROM products WHERE active=1");
const sessions=new Map();
const upload=multer({storage:multer.diskStorage({destination:(req,file,cb)=>cb(null,PRIVATE),filename:(req,file,cb)=>cb(null,crypto.randomUUID()+path.extname(file.originalname).toLowerCase())}),limits:{fileSize:12*1024*1024},fileFilter:(req,file,cb)=>cb(null,/^image\/(jpeg|png|webp|gif)$/.test(file.mimetype))});
const adminLimiter=rateLimit({windowMs:15*60*1000,max:12,standardHeaders:true,legacyHeaders:false});
function admin(req,res,next){const token=req.cookies.drapiq_session; if(!token||!sessions.has(token)){return res.status(401).json({error:"Unauthorized"})} next();}
function config(){return {rip:process.env.RIP||"",paymentMethods:["CCP","BaridiMob"]}}
app.use(express.static(PUBLIC));
app.get("/api/products",(req,res)=>res.json(products.all()));
app.get("/api/config",(req,res)=>res.json(config()));
app.post("/api/order",upload.single("proof"),(req,res)=>{
 try{
 const {productId,email,emailConfirm,method,reference}=req.body;
 if(!req.file)return res.status(400).json({error:"Payment proof image required"});
 if(!email||email.trim().toLowerCase()!==String(emailConfirm||"").trim().toLowerCase())return res.status(400).json({error:"Email mismatch"});
 if(!["CCP","BaridiMob"].includes(method))return res.status(400).json({error:"Invalid payment method"});
 const p=db.prepare("SELECT id FROM products WHERE id=? AND active=1").get(productId);if(!p)return res.status(404).json({error:"Product not found"});
 const id=crypto.randomUUID();db.prepare("INSERT INTO orders(id,product_id,email,method,proof_path,reference) VALUES(?,?,?,?,?,?)").run(id,p.id,email.trim(),method,req.file.path,String(reference||"").slice(0,200));
 res.status(201).json({orderId:id,status:"pending",message:"Order submitted for manual payment review"});
 }catch(e){console.error(e);res.status(500).json({error:"Could not submit order"})}
});
app.post("/api/admin/login",adminLimiter,async(req,res)=>{
 const {username,password}=req.body||{};
 if(username!==process.env.ADMIN_USERNAME||!process.env.ADMIN_PASSWORD_HASH||!await bcrypt.compare(password||"",process.env.ADMIN_PASSWORD_HASH))return res.status(401).json({error:"Invalid credentials"});
 const token=crypto.randomBytes(32).toString("hex");sessions.set(token,true);
 res.cookie("drapiq_session",token,{httpOnly:true,sameSite:"strict",secure:process.env.NODE_ENV==="production",maxAge:8*60*60*1000});res.json({ok:true});
});
app.post("/api/admin/logout",admin,(req,res)=>{sessions.delete(req.cookies.drapiq_session);res.clearCookie("drapiq_session");res.json({ok:true})});
app.get("/api/admin/orders",admin,(req,res)=>res.json(db.prepare(`SELECT o.id,o.email,o.method,o.reference,o.status,o.created_at,p.ar product_ar,p.fr product_fr,p.price FROM orders o JOIN products p ON p.id=o.product_id ORDER BY o.created_at DESC`).all()));
app.get("/api/admin/proof/:id",admin,(req,res)=>{const o=db.prepare("SELECT proof_path FROM orders WHERE id=?").get(req.params.id);if(!o||!fs.existsSync(o.proof_path))return res.sendStatus(404);res.type(path.extname(o.proof_path)).sendFile(o.proof_path)});
app.post("/api/admin/orders/:id/approve",admin,async(req,res)=>{
 const o=db.prepare(`SELECT o.*,p.ar,p.fr,p.file_path FROM orders o JOIN products p ON p.id=o.product_id WHERE o.id=?`).get(req.params.id);
 if(!o)return res.sendStatus(404);if(o.status==="approved")return res.status(409).json({error:"Already approved"});
 if(!o.file_path||!fs.existsSync(o.file_path))return res.status(400).json({error:"Product delivery file is missing"});
 if(!process.env.SMTP_HOST||!process.env.SMTP_USER||!process.env.SMTP_PASS)return res.status(503).json({error:"SMTP is not configured; order not approved"});
 try{
 const transporter=nodemailer.createTransport({host:process.env.SMTP_HOST,port:Number(process.env.SMTP_PORT||587),secure:String(process.env.SMTP_SECURE)==="true",auth:{user:process.env.SMTP_USER,pass:process.env.SMTP_PASS}});
 // Delivery uses an attachment to avoid exposing a public file URL. Configure size limits appropriate to your provider.
 await transporter.sendMail({from:process.env.SMTP_FROM||process.env.SMTP_USER,to:o.email,subject:`Drapiq — ${o.ar||o.fr} / Your digital product`,text:`Thank you for your purchase. Your digital product is attached. Keep this email for your records.`,attachments:[{filename:path.basename(o.file_path),path:o.file_path}]});
 db.prepare("UPDATE orders SET status='approved',approved_at=CURRENT_TIMESTAMP WHERE id=?").run(o.id);res.json({ok:true});
 }catch(e){console.error(e);res.status(500).json({error:"Email delivery failed; order remains pending"})}
});
app.post("/api/admin/products",admin,upload.fields([{name:"cover",maxCount:1},{name:"digitalFile",maxCount:1}]),(req,res)=>{
 try{const b=req.body,cover=req.files.cover?.[0],digital=req.files.digitalFile?.[0];if(!b.ar||!b.fr||!b.price||!digital)return res.status(400).json({error:"Arabic/French title, price and digital file required"});
 const r=db.prepare("INSERT INTO products(ar,fr,da,df,price,category,cover,file_path) VALUES(?,?,?,?,?,?,?,?)").run(b.ar,b.fr,b.da||"",b.df||"",Number(b.price),b.category||"files",cover?"/covers/"+path.basename(cover.path):"",digital.path);
 if(cover){const dir=path.join(PUBLIC,"covers");fs.mkdirSync(dir,{recursive:true});fs.copyFileSync(cover.path,path.join(dir,path.basename(cover.path)));fs.unlinkSync(cover.path)}
 res.status(201).json({id:r.lastInsertRowid});
 }catch(e){console.error(e);res.status(500).json({error:"Product creation failed"})}
});
app.patch("/api/admin/products/:id",admin,(req,res)=>{const b=req.body;const p=db.prepare("SELECT * FROM products WHERE id=?").get(req.params.id);if(!p)return res.sendStatus(404);db.prepare("UPDATE products SET ar=?,fr=?,da=?,df=?,price=?,category=?,active=? WHERE id=?").run(b.ar??p.ar,b.fr??p.fr,b.da??p.da,b.df??p.df,b.price??p.price,b.category??p.category,b.active===undefined?p.active:Number(b.active),p.id);res.json({ok:true})});
app.delete("/api/admin/products/:id",admin,(req,res)=>{const p=db.prepare("SELECT id FROM products WHERE id=?").get(req.params.id);if(!p)return res.sendStatus(404);db.prepare("UPDATE products SET active=0 WHERE id=?").run(p.id);res.json({ok:true})});
app.get("/health",(_,res)=>res.json({ok:true}));
const port=Number(process.env.PORT||3000);app.listen(port,()=>console.log(`Drapiq backend running on :${port}`));
