// shared helpers for the devnet scripts and tests: always devnet, so a test can never spend mainnet SOL (cli.js picks its
// own network: mainnet by default)
const w=require("@solana/web3.js"),fs=require("fs"),path=require("path");
const RPC=process.env.HELIUS_API_KEY?`https://devnet.helius-rpc.com/?api-key=${process.env.HELIUS_API_KEY}`:"https://api.devnet.solana.com";
const conn=new w.Connection(RPC,"confirmed");
const load=f=>w.Keypair.fromSecretKey(Uint8Array.from(JSON.parse(fs.readFileSync(f))));
const mainWallet=()=>load(path.join(process.env.HOME,".config/solana/devnet-wallet.json"));
const keyFile=n=>load(path.join(__dirname,"keys",n+".json"));
// send without websockets (avoids hanging node processes)
async function send(tx,signers,opts={}){
  const {blockhash,lastValidBlockHeight}=await conn.getLatestBlockhash("confirmed");
  tx.recentBlockhash=blockhash;tx.feePayer=tx.feePayer||signers[0].publicKey;tx.sign(...signers);
  const sig=await conn.sendRawTransaction(tx.serialize(),{skipPreflight:!!opts.skipPreflight});
  for(;;){const s=(await conn.getSignatureStatuses([sig])).value[0];
    if(s&&(s.confirmationStatus==="confirmed"||s.confirmationStatus==="finalized")){if(s.err)throw Object.assign(new Error("tx failed "+JSON.stringify(s.err)),{sig});return sig}
    if((await conn.getBlockHeight())>lastValidBlockHeight)throw new Error("expired "+sig);
    await new Promise(r=>setTimeout(r,800));}
}
module.exports={w,conn,RPC,load,mainWallet,keyFile,send};
