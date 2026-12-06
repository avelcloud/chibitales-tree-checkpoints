import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { mkdir, mkdtemp, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { auditSource, verifyArchive, writeDaily } from './checkpoint.mjs';
import { blockSubsidy, createSource, entryFromReceipt, sha256d, sha3, ZERO } from './ledger.mjs';

function block(height, previous = ZERO) {
    const subsidy = blockSubsidy(height);
    const closed_at = 1_796_392_800 + height * 600;
    const distributed = height ? 31 : 0;
    const recipients = Number(height > 0);
    const movements = height ? [{ wallet: 'private-wallet-sample', type: 'reward', amount: 31, quest: 'Árbol / 🐱' }] : [];
    const journal = height
        ? '[{"wallet":"private-wallet-sample","type":"reward","amount":31,"quest":"\\u00c1rbol \\/ \\ud83d\\udc31"}]'
        : '[]';
    const format = height ? 'chibitales-guild-v2' : 'chibitales-guild-v1';
    const guild = {
        format, height, guests: 0, guild_credit: subsidy - distributed, guild_opening: 0, reserve: 0,
        personal_root: sha256d('personal' + height), journal_root: sha256d(journal), movements,
    };
    const fields = [format, height, guild.guests, guild.guild_credit, guild.guild_opening, guild.reserve,
        guild.personal_root, guild.journal_root];
    if (height) {
        guild.rewarded_ads = 1;
        fields.push(guild.rewarded_ads);
    }
    const reward_root = sha256d(fields.join('\n'));
    const header = ['chibitales-tree-v1', height, closed_at, previous, subsidy, distributed, recipients, reward_root];
    return {
        format: header[0], height, closed_at, previous_hash: previous, subsidy, distributed, recipients, reward_root,
        block_hash: sha256d(header.join('\n')), guild,
    };
}

const genesisBlock = block(0);
const secondBlock = block(1, genesisBlock.block_hash);
const thirdBlock = block(2, secondBlock.block_hash);

function fixtureSource(blocks, issuedOverride) {
    return {
        async status() {
            return {
                height: blocks.length,
                issued: issuedOverride ?? blocks.reduce((sum, item) => sum + item.subsidy, 0),
                distributed: blocks.reduce((sum, item) => sum + item.distributed, 0),
            };
        },
        async entry(height) {
            return entryFromReceipt(blocks[height]);
        },
    };
}

async function fixture() {
    const { publicKey, privateKey } = generateKeyPairSync('ml-dsa-65');
    const pin = sha3(publicKey.export({ format: 'der', type: 'spki' }));
    const folder = await mkdtemp(join(tmpdir(), 'tree-checkpoint-test-'));
    const genesis = genesisBlock.block_hash;
    const date = day => () => new Date('2026-12-0' + day + 'T12:00:00.000Z');
    return { folder, privateKey, pin, genesis, date };
}

test('checks the Bitcoin-inspired halving boundaries and the proof of a block', () => {
    assert.equal(blockSubsidy(209_999), 5_000_000_000);
    assert.equal(blockSubsidy(210_000), 2_500_000_000);
    assert.equal(blockSubsidy(420_000), 1_250_000_000);
    assert.equal(blockSubsidy(6_930_000), 0);
    assert.match(entryFromReceipt(secondBlock).receipt_sha3_384, /^[a-f0-9]{96}$/);
    const altered = structuredClone(secondBlock);
    altered.guild.movements[0].amount++;
    assert.throws(() => entryFromReceipt(altered), /Guild journal mismatch/);
});

test('reads only the existing public status and receipts through the source adapter', async t => {
    const urls = [];
    t.mock.method(globalThis, 'fetch', async (url, options) => {
        urls.push(url);
        assert.equal(options.redirect, 'error');
        const data = url.searchParams.get('action') === 'ct_tree_status'
            ? { height: 1, issued: genesisBlock.subsidy, distributed: 0 }
            : genesisBlock;
        return Response.json({ success: true, data });
    });
    const source = createSource();
    assert.equal((await source.status()).height, 1);
    assert.equal((await source.entry(0)).block_hash, genesisBlock.block_hash);
    assert.equal(urls[0].hostname, 'chibitales67.com');
    assert.equal(urls[1].searchParams.get('height'), '0');
});

test('signs and verifies a genesis-to-tip archive, then appends exactly once per UTC day', async () => {
    const f = await fixture();
    const firstSource = fixtureSource([genesisBlock, secondBlock]);
    const first = await writeDaily({ ...f, source: firstSource, clock: f.date(6) });
    assert.equal(first.created, true);
    assert.equal(first.envelope.payload.blocks[0].height, 0);
    assert.equal(first.envelope.payload.issued_seeds, 10_000_000_000);
    assert.equal(first.envelope.payload.distributed_seeds, 31);
    const serialized = await readFile(join(f.folder, '2026-12-06.json'), 'utf8');
    assert.ok(!serialized.includes('private-wallet-sample'));
    const retry = await writeDaily({ ...f, source: firstSource, clock: f.date(6) });
    assert.equal(retry.created, false);
    assert.equal(retry.envelope.signature, first.envelope.signature);
    const nextSource = fixtureSource([genesisBlock, secondBlock, thirdBlock]);
    const next = await writeDaily({ ...f, source: nextSource, clock: f.date(7) });
    assert.deepEqual(next.envelope.payload.blocks.map(item => item.height), [2]);
    assert.equal(next.envelope.payload.issued_seeds, 15_000_000_000);
    const archive = await verifyArchive(f.folder, f.pin, f.genesis);
    assert.equal(archive.length, 2);
    assert.equal(await auditSource(archive, nextSource), 3);
    const rewrittenSource = {
        entry: async height => ({
            ...entryFromReceipt([genesisBlock, secondBlock, thirdBlock][height]),
            ...(height === 1 ? { receipt_sha3_384: '1'.repeat(96) } : {}),
        }),
    };
    await assert.rejects(auditSource(archive, rewrittenSource), /differs at height 1/);
});

test('does not sign a broken history, missing genesis or inconsistent origin totals', async () => {
    const f = await fixture();
    await assert.rejects(writeDaily({ ...f, source: fixtureSource([genesisBlock, block(1)]), clock: f.date(6) }),
        /Broken block link/);
    await assert.rejects(writeDaily({
        ...f, genesis: '1'.repeat(64), source: fixtureSource([genesisBlock]), clock: f.date(6),
    }), /Invalid genesis hash/);
    await assert.rejects(writeDaily({
        ...f, source: fixtureSource([genesisBlock], genesisBlock.subsidy + 1), clock: f.date(6),
    }), /counters do not reconcile/);
    assert.deepEqual(await verifyArchive(f.folder, f.pin, f.genesis), []);
});

test('detects a changed archived checkpoint, a wrong public key and missing history', async () => {
    const f = await fixture();
    await writeDaily({ ...f, source: fixtureSource([genesisBlock]), clock: f.date(6) });
    const result = await writeDaily({ ...f, source: fixtureSource([genesisBlock, secondBlock]), clock: f.date(7) });
    await assert.rejects(verifyArchive(f.folder, '1'.repeat(96), f.genesis), /trusted fingerprint/);
    const empty = await fixture();
    await writeFile(join(empty.folder, '2026-12-07.json'), JSON.stringify(result.envelope));
    await assert.rejects(verifyArchive(empty.folder, f.pin, f.genesis), /Broken checkpoint link/);
    const file = join(f.folder, '2026-12-06.json');
    const altered = JSON.parse(await readFile(file, 'utf8'));
    altered.payload.blocks[0].receipt_sha3_384 = '1'.repeat(96);
    await writeFile(file, JSON.stringify(altered));
    await assert.rejects(verifyArchive(f.folder, f.pin, f.genesis), /Invalid ML-DSA-65 signature/);
});

test('refuses to read non-file archive entries or disclose malformed file contents', async () => {
    const f = await fixture();
    const name = '2026-12-06.json';
    await mkdir(join(f.folder, name));
    await assert.rejects(verifyArchive(f.folder, f.pin, f.genesis), /must be a regular file/);

    const malformed = await fixture();
    await writeFile(join(malformed.folder, name), 'PRIVATE fixture data');
    await assert.rejects(verifyArchive(malformed.folder, malformed.pin, malformed.genesis), error =>
        error.message === name + ': Invalid checkpoint JSON'
    );
});
