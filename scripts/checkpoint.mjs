import { createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify } from 'node:crypto';
import { link, lstat, mkdir, mkdtemp, readFile, readdir, rmdir, unlink, writeFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { canonical, check, createSource, GENESIS, isHex, isObject, readEntries, sha3, summarize } from './ledger.mjs';

const FORMAT = 'chibitales-tree-checkpoint-v1';
const KEY_TYPE = 'ml-dsa-65';
const DATE_FILE = /^\d{4}-\d{2}-\d{2}\.json$/;

function exportPublicKey(key) {
    check(key.asymmetricKeyType === KEY_TYPE, 'An ML-DSA-65 key is required');
    return key.export({ format: 'der', type: 'spki' });
}

function decodeBase64(text) {
    check(typeof text === 'string', 'Missing base64 value');
    const bytes = Buffer.from(text, 'base64');
    check(bytes.toString('base64') === text, 'Invalid base64 value');
    return bytes;
}

function signatureInput(payload) {
    return Buffer.from(canonical([FORMAT, payload]));
}

function verifySeal(envelope, pin) {
    check(isObject(envelope) && Object.keys(envelope).length === 3 && isObject(envelope.payload),
        'Invalid checkpoint envelope');
    const der = decodeBase64(envelope.public_key);
    check(sha3(der) === pin, 'The public key does not match the trusted fingerprint');
    const key = createPublicKey({ key: der, format: 'der', type: 'spki' });
    check(key.asymmetricKeyType === KEY_TYPE, 'Invalid signature algorithm');
    check(verify(null, signatureInput(envelope.payload), key, decodeBase64(envelope.signature)),
        'Invalid ML-DSA-65 signature');
}

function verifyReceipt(envelope, prior, pin, genesis, fileName) {
    verifySeal(envelope, pin);
    const { payload } = envelope;
    const { blocks, recorded_at_utc } = payload;
    check(typeof recorded_at_utc === 'string' && Number.isFinite(Date.parse(recorded_at_utc)) &&
        new Date(recorded_at_utc).toISOString() === recorded_at_utc &&
        recorded_at_utc.slice(0, 10) + '.json' === fileName, 'Invalid checkpoint date');
    check(Array.isArray(blocks) && blocks.length > 0, 'Empty checkpoint');
    check(payload.format === FORMAT && payload.genesis_sha256d === genesis, 'Unknown checkpoint or genesis');
    const parentHash = prior ? sha3(canonical(prior)) : null;
    check(payload.previous_checkpoint_sha3_384 === parentHash, 'Broken checkpoint link');
    check(!prior || recorded_at_utc > prior.payload.recorded_at_utc, 'Checkpoint date did not advance');
    check(blocks.at(-1).closed_at * 1000 <= Date.parse(recorded_at_utc), 'Checkpoint contains a future block');

    const totals = summarize(blocks, prior?.payload, genesis);
    for (const field of Object.keys(totals)) {
        check(payload[field] === totals[field], 'Checkpoint total mismatch: ' + field);
    }
    check(Object.keys(payload).length === 8, 'Unexpected public checkpoint fields');
    return envelope;
}

export async function verifyArchive(folder, pin, genesis = GENESIS) {
    check(isHex(pin, 96), 'Set the trusted SHA3-384 fingerprint of the ML-DSA-65 public key');
    check((await lstat(folder)).isDirectory(), 'The checkpoint folder must be a real directory');
    const files = (await readdir(folder, { withFileTypes: true })).filter(file => DATE_FILE.test(file.name));
    check(files.every(file => file.isFile()), 'Each dated checkpoint must be a regular file');
    const names = files.map(file => file.name).sort();
    const receipts = [];
    for (const name of names) {
        try {
            const raw = await readFile(join(folder, name), 'utf8');
            let file;
            try {
                file = JSON.parse(raw);
            } catch {
                throw new Error('Invalid checkpoint JSON');
            }
            receipts.push(verifyReceipt(file, receipts.at(-1), pin, genesis, name));
        } catch (error) {
            throw new Error(name + ': ' + error.message, { cause: error });
        }
    }
    return receipts;
}

async function writeNewReceipt(folder, name, envelope) {
    const scratch = await mkdtemp(join(folder, '.pending-'));
    const file = join(scratch, 'checkpoint.json');
    try {
        await writeFile(file, JSON.stringify(envelope, null, 2) + '\n', { flag: 'wx' });
        // A hard link publishes the complete file atomically and fails if its name already exists.
        await link(file, join(folder, name));
    } finally {
        await unlink(file).catch(error => {
            if (error.code !== 'ENOENT') throw error;
        });
        await rmdir(scratch);
    }
}

export async function writeDaily({
    folder,
    privateKey,
    pin,
    source = createSource(),
    genesis = GENESIS,
    clock = () => new Date(),
}) {
    const publicDer = exportPublicKey(createPublicKey(privateKey));
    check(sha3(publicDer) === pin, 'The signer does not match the trusted public key');

    await mkdir(folder, { recursive: true });
    const archive = await verifyArchive(folder, pin, genesis);
    const previous = archive.at(-1);
    const initialDate = clock().toISOString();
    if (previous?.payload.recorded_at_utc.slice(0, 10) === initialDate.slice(0, 10)) {
        return { created: false, envelope: previous };
    }

    const head = previous?.payload.blocks.at(-1);
    const from = head ? head.height + 1 : 0;
    const status = await source.status();
    check(status.height > from, 'The Tree has no new closed blocks');
    if (head) {
        const sourceHead = await source.entry(head.height);
        check(canonical(sourceHead) === canonical(head), 'The source no longer matches the last published block');
    }

    const blocks = await Array.fromAsync(readEntries(source, from, status.height));
    const totals = summarize(blocks, previous?.payload, genesis);
    check(status.issued === totals.issued_seeds && status.distributed === totals.distributed_seeds,
        'The source counters do not reconcile with the verified blocks');
    const recorded_at_utc = clock().toISOString();
    const payload = {
        format: FORMAT,
        recorded_at_utc,
        genesis_sha256d: genesis,
        previous_checkpoint_sha3_384: previous ? sha3(canonical(previous)) : null,
        ...totals,
        blocks,
    };
    const envelope = {
        payload,
        signature: sign(null, signatureInput(payload), privateKey).toString('base64'),
        public_key: publicDer.toString('base64'),
    };
    const name = recorded_at_utc.slice(0, 10) + '.json';
    verifyReceipt(envelope, previous, pin, genesis, name);
    await writeNewReceipt(folder, name, envelope);
    return { created: true, envelope };
}

export async function auditSource(archive, source = createSource()) {
    const entries = archive.flatMap(receipt => receipt.payload.blocks);
    let compared = 0;
    for await (const entry of readEntries(source, 0, entries.length)) {
        check(canonical(entry) === canonical(entries[compared]), 'The source differs at height ' + compared);
        compared++;
    }
    return compared;
}

async function main() {
    const [command, directory, extra] = process.argv.slice(2);
    check(directory && !extra && ['keygen', 'daily', 'verify', 'audit'].includes(command),
        'Usage: node checkpoint.mjs <keygen|daily|verify|audit> <directory>');
    const folder = resolve(directory);
    if (command === 'keygen') {
        const { publicKey, privateKey } = generateKeyPairSync(KEY_TYPE);
        await mkdir(folder, { mode: 0o700, recursive: true });
        await writeFile(join(folder, 'signing-key.pem'), privateKey.export({ format: 'pem', type: 'pkcs8' }),
            { mode: 0o600, flag: 'wx' });
        console.log('Public key fingerprint (SHA3-384):', sha3(exportPublicKey(publicKey)));
        return;
    }

    const pin = process.env.TREE_CHECKPOINT_KEY_SHA3_384;
    if (command === 'daily') {
        const key = process.env.TREE_CHECKPOINT_SIGNING_KEY_PEM;
        check(key, 'The external signer is missing its private key');
        const result = await writeDaily({ folder, privateKey: createPrivateKey(key), pin });
        const { payload } = result.envelope;
        console.log(result.created ? 'Saved daily checkpoint:' : 'Already saved:',
            payload.recorded_at_utc, 'through block', payload.blocks.at(-1).height);
        return;
    }

    const archive = await verifyArchive(folder, pin);
    check(archive.length > 0, 'No checkpoints in the archive');
    console.log('Verified checkpoints:', archive.length, 'through block', archive.at(-1).payload.blocks.at(-1).height);
    if (command === 'audit') console.log('Compared source blocks:', await auditSource(archive));
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
    main().catch(error => {
        console.error(error.message);
        process.exitCode = 1;
    });
}
