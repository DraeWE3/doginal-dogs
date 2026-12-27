/*
 * CryptoPay: wallet-to-wallet payments with no dependencies and no UI.
 * Funds go straight from the payer's wallet to the recipient. Nothing here
 * ever holds money, private keys or token approvals.
 *
 * All token amounts are BigInt in the token's smallest unit.
 */
(function (global) {
  'use strict';

  // ---------------------------------------------------------------- networks
  const ETH = { symbol: 'ETH', name: 'Ether', decimals: 18, priceId: 'coingecko:ethereum' };

  // `stable` tokens are charged 1:1 with USD instead of at the market price.
  const CHAINS = {
    1: {
      name: 'Ethereum', slug: 'ethereum', native: ETH, confirmations: 2, explorer: 'https://etherscan.io',
      rpc: ['https://ethereum-rpc.publicnode.com', 'https://eth.drpc.org', 'https://cloudflare-eth.com'],
      tokens: [
        { symbol: 'USDC', address: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48', stable: true },
        { symbol: 'USDT', address: '0xdAC17F958D2ee523a2206206994597C13D831ec7', stable: true },
        { symbol: 'DAI', address: '0x6B175474E89094C44Da98b954EedeAC495271d0F', stable: true },
      ],
    },
    8453: {
      name: 'Base', slug: 'base', native: ETH, confirmations: 3, explorer: 'https://basescan.org',
      rpc: ['https://base-rpc.publicnode.com', 'https://mainnet.base.org'],
      tokens: [
        { symbol: 'USDC', address: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913', stable: true },
        { symbol: 'DAI', address: '0x50c5725949A6F0c72E6C4a641F24049A917DB0Cb', stable: true },
      ],
    },
    42161: {
      name: 'Arbitrum', slug: 'arbitrum', native: ETH, confirmations: 3, explorer: 'https://arbiscan.io',
      rpc: ['https://arbitrum-one-rpc.publicnode.com', 'https://arb1.arbitrum.io/rpc'],
      tokens: [
        { symbol: 'USDC', address: '0xaf88d065e77c8cC2239327C5EDb3A432268e5831', stable: true },
        { symbol: 'USDT', address: '0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9', stable: true },
      ],
    },
    10: {
      name: 'Optimism', slug: 'optimism', native: ETH, confirmations: 3, explorer: 'https://optimistic.etherscan.io',
      rpc: ['https://optimism-rpc.publicnode.com', 'https://mainnet.optimism.io'],
      tokens: [
        { symbol: 'USDC', address: '0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85', stable: true },
        { symbol: 'USDT', address: '0x94b008aA00579c1307B0EF2c499aD98a8ce58e58', stable: true },
      ],
    },
    137: {
      name: 'Polygon', slug: 'polygon', confirmations: 5, explorer: 'https://polygonscan.com',
      native: { symbol: 'POL', name: 'POL', decimals: 18, priceId: 'coingecko:polygon-ecosystem-token' },
      rpc: ['https://polygon-bor-rpc.publicnode.com', 'https://polygon.drpc.org'],
      tokens: [
        { symbol: 'USDC', address: '0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359', stable: true },
        { symbol: 'USDT', address: '0xc2132D05D31c914a87C6611C10748AEb04B58e8F', stable: true },
      ],
    },
    56: {
      name: 'BNB Chain', slug: 'bsc', confirmations: 5, explorer: 'https://bscscan.com',
      native: { symbol: 'BNB', name: 'BNB', decimals: 18, priceId: 'coingecko:binancecoin' },
      rpc: ['https://bsc-rpc.publicnode.com', 'https://bsc-dataseed.bnbchain.org'],
      tokens: [
        { symbol: 'USDC', address: '0x8AC76a51cc950d9822D68b83fE1Ad97B32Cd580d', stable: true },
        { symbol: 'USDT', address: '0x55d398326f99059fF775485246999027B3197955', stable: true },
      ],
    },
    // Test networks: free play money, only offered when testMode is on.
    84532: {
      name: 'Base Sepolia', slug: null, testnet: true, native: ETH, confirmations: 2, explorer: 'https://sepolia.basescan.org',
      rpc: ['https://base-sepolia-rpc.publicnode.com', 'https://sepolia.base.org'],
      tokens: [{ symbol: 'USDC', address: '0x036CbD53842c5426634e7929541eC2318f3dCF7e', stable: true }],
    },
    11155111: {
      name: 'Ethereum Sepolia', slug: null, testnet: true, native: ETH, confirmations: 2, explorer: 'https://sepolia.etherscan.io',
      rpc: ['https://ethereum-sepolia-rpc.publicnode.com', 'https://sepolia.drpc.org'],
      tokens: [{ symbol: 'USDC', address: '0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238', stable: true }],
    },
  };

  const TRANSFER_TOPIC = '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef';
  const QUOTE_TTL_MS = 90_000;
  const MAX_PRICE_AGE_S = 3600;
  const MIN_PRICE_CONFIDENCE = 0.9;

  // ------------------------------------------------------------------ errors
  class PayError extends Error {
    constructor(code, message) { super(message); this.name = 'PayError'; this.code = code; }
  }
  const fail = (code, message) => { throw new PayError(code, message); };

  function walletError(e) {
    if (e instanceof PayError) return e;
    const code = e && (e.code ?? e.data?.originalError?.code);
    if (code === 4001 || code === 'ACTION_REJECTED') return new PayError('REJECTED', 'You cancelled the request in your wallet. Nothing was sent.');
    if (code === -32002) return new PayError('WALLET_BUSY', 'Your wallet already has a request open. Open the wallet to finish it.');
    return new PayError('WALLET', (e && e.message ? String(e.message) : 'The wallet returned an unknown error.').slice(0, 200));
  }

  // -------------------------------------------------- keccak-256 (checksums)
  const keccak256Hex = (() => {
    const M = (1n << 64n) - 1n;
    const rotl = (x, n) => (n ? ((x << n) | (x >> (64n - n))) & M : x);
    const RC = [], ROT = Array(25).fill(0n);
    for (let i = 0, r = 1; i < 24; i++) {
      let c = 0n;
      for (let j = 0; j < 7; j++) {
        if (r & 1) c ^= 1n << ((1n << BigInt(j)) - 1n);
        r = (r << 1) ^ ((r >> 7) * 0x171);
      }
      RC.push(c);
    }
    for (let x = 1, y = 0, t = 0; t < 24; t++) {
      ROT[x + 5 * y] = BigInt((((t + 1) * (t + 2)) / 2) % 64);
      [x, y] = [y, (2 * x + 3 * y) % 5];
    }
    return (text) => {
      const input = new TextEncoder().encode(text), rate = 136;
      const data = new Uint8Array(Math.ceil((input.length + 1) / rate) * rate);
      data.set(input);
      data[input.length] ^= 0x01;
      data[data.length - 1] ^= 0x80;
      const s = Array(25).fill(0n), view = new DataView(data.buffer);
      for (let off = 0; off < data.length; off += rate) {
        for (let i = 0; i < rate / 8; i++) s[i] ^= view.getBigUint64(off + i * 8, true);
        for (let round = 0; round < 24; round++) {
          const c = [0, 1, 2, 3, 4].map((x) => s[x] ^ s[x + 5] ^ s[x + 10] ^ s[x + 15] ^ s[x + 20]);
          for (let x = 0; x < 5; x++) {
            const d = c[(x + 4) % 5] ^ rotl(c[(x + 1) % 5], 1n);
            for (let y = 0; y < 25; y += 5) s[x + y] ^= d;
          }
          const b = Array(25);
          for (let x = 0; x < 5; x++) for (let y = 0; y < 5; y++) b[y + 5 * ((2 * x + 3 * y) % 5)] = rotl(s[x + 5 * y], ROT[x + 5 * y]);
          for (let x = 0; x < 5; x++) for (let y = 0; y < 25; y += 5) s[x + y] = b[x + y] ^ (~b[((x + 1) % 5) + y] & M & b[((x + 2) % 5) + y]);
          s[0] ^= RC[round];
        }
      }
      let out = '';
      for (let i = 0; i < 4; i++) for (let j = 0n; j < 8n; j++) out += Number((s[i] >> (8n * j)) & 255n).toString(16).padStart(2, '0');
      return out;
    };
  })();

  function toChecksum(address) {
    const a = address.toLowerCase().slice(2), h = keccak256Hex(a);
    return '0x' + [...a].map((c, i) => (parseInt(h[i], 16) >= 8 ? c.toUpperCase() : c)).join('');
  }

  // Returns the checksummed address, or null. Mixed-case input must carry a
  // valid checksum, which catches almost every typo.
  function parseAddress(value) {
    const v = String(value ?? '').trim();
    if (!/^0x[0-9a-fA-F]{40}$/.test(v) || /^0x0{40}$/.test(v)) return null;
    const sum = toChecksum(v), body = v.slice(2);
    const singleCase = body === body.toLowerCase() || body === body.toUpperCase();
    return singleCase || v === sum ? sum : null;
  }

  // ----------------------------------------------------------------- numbers
  function parseUnits(text, decimals) {
    const v = String(text).trim();
    if (!/^(\d+\.?\d*|\.\d+)$/.test(v)) fail('AMOUNT', 'Enter an amount using digits and a dot, for example 12.50.');
    const [whole, frac = ''] = v.split('.');
    if (frac.length > decimals) fail('AMOUNT', `This token allows at most ${decimals} decimal places.`);
    return BigInt((whole || '0') + frac.padEnd(decimals, '0'));
  }

  function formatUnits(value, decimals, maxFraction = decimals) {
    const s = value.toString().padStart(decimals + 1, '0');
    const whole = s.slice(0, s.length - decimals);
    const frac = s.slice(s.length - decimals).slice(0, maxFraction).replace(/0+$/, '');
    return frac ? `${whole}.${frac}` : whole;
  }

  // USD to token units, always rounding up so the recipient is never short.
  function usdToUnits(usd, price, decimals) {
    const usdMicro = BigInt(Math.round(usd * 1e6));
    const priceE18 = BigInt(Math.round(price * 1e18));
    if (usdMicro <= 0n || priceE18 <= 0n) fail('PRICE', 'This token has no usable price.');
    let units = (usdMicro * 10n ** 12n * 10n ** BigInt(decimals) + priceE18 - 1n) / priceE18;
    if (decimals > 8) {
      const step = 10n ** BigInt(decimals - 8);
      units = ((units + step - 1n) / step) * step;
    }
    return units;
  }

  // --------------------------------------------------------------- chain I/O
  const hex = (n) => '0x' + BigInt(n).toString(16);
  const pad = (h) => h.replace(/^0x/, '').toLowerCase().padStart(64, '0');
  const same = (a, b) => String(a).toLowerCase() === String(b).toLowerCase();
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  const transferData = (to, amount) => '0xa9059cbb' + pad(to) + pad(hex(amount));

  // Reads use public nodes, so they keep working whichever network the wallet is on.
  async function rpc(chainId, method, params = []) {
    let lastError;
    for (const url of CHAINS[chainId].rpc) {
      const abort = new AbortController();
      const timer = setTimeout(() => abort.abort(), 10_000);
      try {
        const res = await fetch(url, {
          method: 'POST', signal: abort.signal, headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
        });
        const body = await res.json();
        if (body.error) {
          const err = new Error(body.error.message || 'RPC error');
          // The chain itself said no, so another node would say the same.
          err.reverted = body.error.code === 3 || /revert|insufficient funds|exceeds (balance|allowance)/i.test(err.message);
          throw err;
        }
        if (!('result' in body)) throw new Error('Malformed RPC response');
        return body.result;
      } catch (e) {
        lastError = e;
        if (e.reverted) throw e;
      } finally { clearTimeout(timer); }
    }
    const err = new PayError('NETWORK', `Could not reach ${CHAINS[chainId].name}. Check your connection and try again.`);
    err.cause = lastError;
    throw err;
  }

  const call = (chainId, to, data) => rpc(chainId, 'eth_call', [{ to, data }, 'latest']);

  // Handles both `string` symbols and the older `bytes32` ones.
  function decodeText(h) {
    const bytes = Uint8Array.from((h || '0x').slice(2).match(/../g) || [], (b) => parseInt(b, 16));
    let part = bytes;
    if (bytes.length > 32) {
      const len = Number(BigInt('0x' + h.slice(66, 130)));
      part = bytes.slice(64, 64 + Math.min(len, 64));
    }
    return new TextDecoder().decode(part).replace(/[^\x20-\x7e\u00a1-\u024f\u20a0-\u20bf]/g, '').trim().slice(0, 16);
  }

  const tokenCache = new Map();
  async function loadToken(chainId, address) {
    const parsed = parseAddress(address);
    if (!parsed) fail('TOKEN', 'That is not a valid token contract address.');
    const key = chainId + ':' + parsed;
    if (tokenCache.has(key)) return tokenCache.get(key);
    const listed = CHAINS[chainId].tokens.find((t) => same(t.address, parsed));
    let dec, sym;
    try {
      [dec, sym] = await Promise.all([call(chainId, parsed, '0x313ce567'), call(chainId, parsed, '0x95d89b41')]);
    } catch (e) {
      if (e instanceof PayError) throw e;
      dec = '0x';
    }
    if (!dec || dec === '0x' || BigInt(dec) > 36n) fail('TOKEN', `No token found at that address on ${CHAINS[chainId].name}.`);
    const token = {
      address: parsed, decimals: Number(BigInt(dec)), listed: !!listed, stable: !!listed?.stable,
      symbol: listed?.symbol || decodeText(sym) || 'TOKEN',
    };
    tokenCache.set(key, token);
    return token;
  }

  const nativeToken = (chainId) => ({ ...CHAINS[chainId].native, address: null, listed: true, stable: false });

  async function getBalance(chainId, token, owner) {
    return BigInt(token.address
      ? await call(chainId, token.address, '0x70a08231' + pad(owner))
      : await rpc(chainId, 'eth_getBalance', [owner, 'latest']));
  }

  // USD price, or null when there is no fresh, trustworthy one.
  async function getPrice(chainId, token) {
    if (token.stable) return 1;
    const chain = CHAINS[chainId];
    const id = token.address ? (chain.slug ? `${chain.slug}:${token.address}` : null) : chain.native.priceId;
    if (!id) return null;
    try {
      const res = await fetch('https://coins.llama.fi/prices/current/' + id);
      if (!res.ok) return null;
      const p = (await res.json()).coins?.[id];
      if (!p || !(p.price > 0) || !(p.confidence >= MIN_PRICE_CONFIDENCE)) return null;
      if (Date.now() / 1000 - p.timestamp > MAX_PRICE_AGE_S) return null;
      return p.price;
    } catch { return null; }
  }

  // ----------------------------------------------------------------- wallets
  // EIP-6963 finds every installed wallet; window.ethereum is the fallback.
  function watchWallets(onChange) {
    const found = new Map();
    const list = () => {
      if (found.size) return [...found.values()];
      return global.ethereum ? [{ id: 'injected', name: 'Browser wallet', icon: null, provider: global.ethereum }] : [];
    };
    global.addEventListener('eip6963:announceProvider', (e) => {
      const { info, provider } = e.detail || {};
      if (!info?.uuid || !provider?.request) return;
      const icon = /^data:image\//.test(info.icon || '') ? info.icon : null;
      found.set(info.rdns || info.uuid, { id: info.rdns || info.uuid, name: String(info.name || 'Wallet').slice(0, 40), icon, provider });
      onChange(list());
    });
    global.dispatchEvent(new Event('eip6963:requestProvider'));
    onChange(list());
    // Some wallets inject late.
    global.addEventListener('ethereum#initialized', () => onChange(list()), { once: true });
    setTimeout(() => onChange(list()), 800);
  }

  async function connect(provider) {
    try {
      const [account] = await provider.request({ method: 'eth_requestAccounts' });
      return parseAddress(account) || fail('WALLET', 'The wallet did not share an account.');
    } catch (e) { throw walletError(e); }
  }

  async function switchChain(provider, chainId) {
    const target = hex(chainId), chain = CHAINS[chainId];
    const current = async () => Number(await provider.request({ method: 'eth_chainId' }));
    if ((await current()) === chainId) return;
    try {
      await provider.request({ method: 'wallet_switchEthereumChain', params: [{ chainId: target }] });
    } catch (e) {
      const unknown = e.code === 4902 || e.data?.originalError?.code === 4902 || /unrecognized chain|not been added/i.test(e.message || '');
      if (!unknown) throw e;
      await provider.request({
        method: 'wallet_addEthereumChain',
        params: [{
          chainId: target, chainName: chain.name, rpcUrls: chain.rpc, blockExplorerUrls: [chain.explorer],
          nativeCurrency: { name: chain.native.name, symbol: chain.native.symbol, decimals: 18 },
        }],
      });
    }
    if ((await current()) !== chainId) fail('CHAIN', `Switch your wallet to ${chain.name} and try again.`);
  }

  // ---------------------------------------------------------------- checkout
  function create(config) {
    const recipient = parseAddress(config.recipient);
    const priceUsd = config.priceUsd == null || config.priceUsd === '' ? null : Number(config.priceUsd);
    if (priceUsd !== null && !(priceUsd > 0)) throw new Error('CryptoPay: priceUsd must be a positive number or null');
    const chainIds = Object.keys(CHAINS).map(Number)
      .filter((id) => !!CHAINS[id].testnet === !!config.testMode)
      .filter((id) => config.testMode || !config.chains || config.chains.includes(id))
      .sort((a, b) => (config.chains || []).indexOf(a) - (config.chains || []).indexOf(b));
    const storeKey = 'cryptopay:pending:' + recipient;

    const pending = {
      get() {
        try {
          const p = JSON.parse(localStorage.getItem(storeKey));
          return p && CHAINS[p.chainId] && /^0x[0-9a-f]{64}$/i.test(p.hash) ? { ...p, amount: BigInt(p.amount) } : null;
        } catch { return null; }
      },
      set(p) { try { localStorage.setItem(storeKey, JSON.stringify({ ...p, amount: p.amount.toString() })); } catch { /* storage blocked */ } },
      clear() { try { localStorage.removeItem(storeKey); } catch { /* storage blocked */ } },
    };

    // How much to pay. With a fixed USD price the amount comes from the live
    // rate; otherwise the payer types it.
    async function quote({ chainId, token, amountText }) {
      const price = await getPrice(chainId, token);
      if (priceUsd !== null) {
        if (price === null) fail('PRICE', `There is no reliable price for ${token.symbol} right now. Choose another token.`);
        return { chainId, token, price, usd: priceUsd, amount: usdToUnits(priceUsd, price, token.decimals), at: Date.now() };
      }
      const amount = parseUnits(amountText, token.decimals);
      if (amount <= 0n) fail('AMOUNT', 'Enter an amount above zero.');
      return { chainId, token, price, amount, usd: price === null ? null : Number(formatUnits(amount, token.decimals)) * price, at: Date.now() };
    }

    async function pay({ provider, account, quote: q, onStatus = () => {} }) {
      if (!recipient) fail('CONFIG', 'This page has no valid receiving address yet.');
      if (!chainIds.includes(q.chainId)) fail('CHAIN', 'That network is not accepted here.');
      if (pending.get()) fail('PENDING', 'A payment from this browser is still being confirmed.');
      if (priceUsd !== null && Date.now() - q.at > QUOTE_TTL_MS) fail('QUOTE_EXPIRED', 'The price was out of date and has been refreshed. Check the amount and pay again.');
      const { chainId, token, amount } = q, chain = CHAINS[chainId];
      if (token.address && same(token.address, recipient)) fail('CONFIG', 'The receiving address is a token contract.');

      onStatus('checking');
      const [balance, gasBalance] = await Promise.all([getBalance(chainId, token, account), getBalance(chainId, nativeToken(chainId), account)]);
      if (balance < amount) fail('BALANCE', `You have ${formatUnits(balance, token.decimals, 6)} ${token.symbol} on ${chain.name}, which is not enough.`);

      const tx = token.address
        ? { from: account, to: token.address, value: '0x0', data: transferData(recipient, amount) }
        : { from: account, to: recipient, value: hex(amount) };

      // Dry run on the real chain, so a doomed payment never costs a fee.
      let gas;
      try { gas = BigInt(await rpc(chainId, 'eth_estimateGas', [tx])); } catch (e) {
        if (!e.reverted) throw e;
        if (/insufficient funds/i.test(e.message)) fail('GAS', `You need a little more ${chain.native.symbol} on ${chain.name} for the network fee.`);
        fail('REVERT', `${token.symbol} would reject this transfer, so nothing was sent.`);
      }
      const fee = gas * BigInt(await rpc(chainId, 'eth_gasPrice'));
      // Smart wallets can have their fee sponsored, so only stop plain accounts.
      if (gasBalance < fee + (token.address ? 0n : amount) && (await rpc(chainId, 'eth_getCode', [account, 'latest'])) === '0x') {
        fail('GAS', `You need about ${formatUnits(fee, 18, 8)} ${chain.native.symbol} on ${chain.name} for the network fee.`);
      }

      let hash;
      try {
        onStatus('switching');
        await switchChain(provider, chainId);
        const [active] = await provider.request({ method: 'eth_accounts' });
        if (!same(active, account)) fail('ACCOUNT', 'Your wallet account changed. Check it and pay again.');
        onStatus('signing');
        hash = await provider.request({ method: 'eth_sendTransaction', params: [{ ...tx, chainId: hex(chainId) }] });
      } catch (e) { throw walletError(e); }
      if (!/^0x[0-9a-f]{64}$/i.test(hash)) fail('WALLET', 'The wallet did not return a transaction ID. Check its activity before paying again.');

      const record = { hash, chainId, amount, account, token: { symbol: token.symbol, address: token.address, decimals: token.decimals }, usd: q.usd, at: Date.now() };
      pending.set(record);
      return track(record, onStatus);
    }

    // Follow a sent transaction until it is final. Safe to call again after a reload.
    async function track(record, onStatus = () => {}, timeoutMs = 15 * 60_000) {
      const { hash, chainId } = record, chain = CHAINS[chainId], deadline = Date.now() + timeoutMs;
      let nonce = null;
      onStatus('confirming', record);
      while (Date.now() < deadline) {
        try {
          const receipt = await rpc(chainId, 'eth_getTransactionReceipt', [hash]);
          if (receipt) {
            if (BigInt(receipt.status) !== 1n) { pending.clear(); return { state: 'failed', ...record }; }
            const head = BigInt(await rpc(chainId, 'eth_blockNumber'));
            if (head - BigInt(receipt.blockNumber) + 1n >= BigInt(chain.confirmations)) {
              const received = await amountReceived(record, receipt);
              pending.clear();
              return { state: received === null ? 'unverified' : received >= record.amount ? 'paid' : 'underpaid', ...record, received };
            }
          } else if (nonce === null) {
            const tx = await rpc(chainId, 'eth_getTransactionByHash', [hash]);
            if (tx) nonce = BigInt(tx.nonce);
          } else if (BigInt(await rpc(chainId, 'eth_getTransactionCount', [record.account, 'latest'])) > nonce
            && !(await rpc(chainId, 'eth_getTransactionReceipt', [hash]))) {
            // Same slot, different transaction: sped up or cancelled in the wallet.
            return { state: 'replaced', ...record };
          }
        } catch { /* temporary network trouble, keep polling */ }
        await sleep(3000);
      }
      return { state: 'pending', ...record };
    }

    // What actually arrived, read from the chain. null means it cannot be told
    // from the receipt (coins sent through a smart-contract wallet).
    async function amountReceived(record, receipt) {
      if (record.token.address) {
        return receipt.logs
          .filter((l) => same(l.address, record.token.address) && l.topics.length === 3 && l.topics[0] === TRANSFER_TOPIC && same(l.topics[2], '0x' + pad(recipient)))
          .reduce((sum, l) => sum + BigInt(l.data), 0n);
      }
      const tx = await rpc(record.chainId, 'eth_getTransactionByHash', [record.hash]);
      return tx && same(tx.to, recipient) ? BigInt(tx.value) : null;
    }

    return {
      recipient, priceUsd, chainIds, testMode: !!config.testMode,
      quote, pay, track, pending,
      txUrl: (chainId, hash) => `${CHAINS[chainId].explorer}/tx/${hash}`,
    };
  }

  global.CryptoPay = { create, CHAINS, PayError, watchWallets, connect, loadToken, nativeToken, getBalance, parseAddress, parseUnits, formatUnits, usdToUnits };
})(window);
