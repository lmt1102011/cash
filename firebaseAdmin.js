/*
  Secure Firebase Admin initialization.
  - Prefer setting `FIREBASE_SERVICE_ACCOUNT_BASE64` (base64 of JSON) in environment
  - Or use `GOOGLE_APPLICATION_CREDENTIALS` path on trusted servers (not in repo)
  This file never reads a JSON file from disk by default to avoid accidental commits.
*/
const admin = require('firebase-admin');
const fs = require('fs');

function initAdmin(){
  // 1) Try base64-encoded service account JSON from env (recommended for container deployments)
  const svcB64 = process.env.FIREBASE_SERVICE_ACCOUNT_BASE64;
  if (svcB64) {
    try{
      const json = Buffer.from(svcB64, 'base64').toString('utf8');
      const obj = JSON.parse(json);
      admin.initializeApp({ credential: admin.credential.cert(obj) });
      return;
    }catch(err){
      console.error('Failed to parse FIREBASE_SERVICE_ACCOUNT_BASE64', err.message);
    }
  }

  // 2) If GOOGLE_APPLICATION_CREDENTIALS is set and points to a file on the server, use it
  const gac = process.env.GOOGLE_APPLICATION_CREDENTIALS;
  if (gac && fs.existsSync(gac)){
    try{
      const obj = require(gac);
      admin.initializeApp({ credential: admin.credential.cert(obj) });
      return;
    }catch(err){ console.error('Failed to load GOOGLE_APPLICATION_CREDENTIALS', err.message); }
  }

  // 3) Last resort: try default credentials (useful on GCP)
  try{ admin.initializeApp(); }catch(e){ console.error('firebase-admin init failed', e.message); }
}

initAdmin();

const db = admin.firestore ? admin.firestore() : null;
module.exports = { admin, db };
