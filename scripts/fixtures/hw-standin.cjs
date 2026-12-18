// A stand-in for /hw/bhwi_wasm.js in the state matrix: one Trezor with passphrase protection
// on, whose first key read fails and whose later ones answer, and which shows the wallets' first
// receive address when asked. No device, no USB. The smoke
// suite has its own, larger stand-in with every device and a call log.
const PUB = 'tpubDDKt73GkzH3uet2VMDrbFDhsc6QsFFvL9UhyVvve7TXwLuwHfw2Dd1kF8se2mxnrFBXH19s8Mb4FLFCe8sbF9yHPiy1rzp9zjBzbquNmLbs';
const FINGERPRINT = '98b6f203';
// The first receive address the state matrix's wallets answer with (`/api/wallets/new/addresses`).
const FIRST_ADDRESS = 'tb1qfirstrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrr';
const KEY_ERROR = 'Failed to get public key: Device(0x6a82)';
const MODULE = `
  let keyReads = 0;
  export default async function init(){}
  export function initialize_logging(){}
  export class Client {
    async connect_trezor(){}
    trezor_protocol(){ return 'v1'; }
    async unlock(){}
    async get_info(){ return {label:'Safe 5',firmware:'2.8.9',passphrase_protection:true,on_device_passphrase_entry:true,needs_passphrase_sent:false}; }
    async get_master_fingerprint(){ return '${FINGERPRINT}'; }
    async get_extended_pubkey(){ if(keyReads++ === 0) throw new Error('${KEY_ERROR}'); return '${PUB}'; }
    async display_address_by_path(){ return '${FIRST_ADDRESS}'; }
    free(){}
  }
`;
module.exports = { MODULE, PUB, FINGERPRINT, KEY_ERROR };
