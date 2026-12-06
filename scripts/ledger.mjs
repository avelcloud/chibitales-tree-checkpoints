import { createHash } from 'node:crypto';
import { setTimeout as delay } from 'node:timers/promises';

export const SOURCE = 'https://chibitales67.com/wp-admin/admin-ajax.php';
export const GENESIS = 'f4b207fac08141b3ba9b6abff407d3fe1796abf158e49d01f27fc169caf3f9be';
export const CAP = 2_100_000_000_000_000;
export const ZERO = '0'.repeat(64);
const FORMAT = 'chibitales-tree-v1';
const INTERVAL = 600;
const HALVING = 210_000;

export function check(condition, message) {
    if (!condition) throw new Error(message);
}

export function isObject(value) {
    return value !== null && typeof value === 'object' && !Array.isArray(value);
}

export function uint(value) {
    return Number.isSafeInteger(value) && value >= 0;
}

export function isHex(value, length) {
    return typeof value === 'string' && value.length === length && !/[^0-9a-f]/.test(value);
}

// Stable serialization for JSON strings, exact integers and recursively sorted object keys.
export function canonical(value) {
    if (typeof value === 'string') {
        check(value.isWellFormed(), 'Invalid Unicode in receipt');
        return JSON.stringify(value);
    }
    if (value === null || typeof value === 'boolean' || Number.isSafeInteger(value)) {
        return JSON.stringify(value);
    }
    if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']';
    check(isObject(value), 'Unsupported receipt value');
    const fields = Object.keys(value).sort().map(key => canonical(key) + ':' + canonical(value[key]));
    return '{' + fields.join(',') + '}';
}

export function sha256d(value) {
    const first = createHash('sha256').update(value).digest();
    return createHash('sha256').update(first).digest('hex');
}

export function sha3(value) {
    return createHash('sha3-384').update(value).digest('hex');
}

export function blockSubsidy(height) {
    const era = Math.floor(height / HALVING);
    return era >= 33 ? 0 : Math.floor(5_000_000_000 / 2 ** era);
}

function headerFrom(block) {
    check(isObject(block) && block.format === FORMAT, 'Unknown block format');
    const { format, height, closed_at, previous_hash, subsidy, distributed, recipients, reward_root, block_hash } = block;
    check([height, closed_at, subsidy, distributed, recipients].every(uint), 'Invalid block amounts');
    check([previous_hash, reward_root, block_hash].every(hash => isHex(hash, 64)), 'Invalid block hash');
    check(closed_at > 0 && subsidy === blockSubsidy(height) && distributed <= subsidy, 'Invalid subsidy or distribution');
    check(recipients > 0 || distributed === 0, 'Distribution without recipients');
    const fields = [format, height, closed_at, previous_hash, subsidy, distributed, recipients, reward_root];
    check(sha256d(fields.join('\n')) === block_hash, 'Block hash mismatch');
    return { format, height, closed_at, previous_hash, subsidy, distributed, recipients, reward_root, block_hash };
}

function guildFrom(block, source) {
    if (source === undefined) return null;
    check(isObject(source) && Array.isArray(source.movements), 'Missing guild movements');
    const { format, height, guests, guild_credit, guild_opening, reserve, personal_root, journal_root, movements } = source;
    const rewarded_ads = source.rewarded_ads ?? 0;
    check([height, guests, guild_credit, guild_opening, reserve, rewarded_ads].every(uint), 'Invalid guild accounting');
    check([personal_root, journal_root].every(hash => isHex(hash, 64)), 'Invalid guild hash');
    check(height === block.height && guild_credit === block.subsidy - block.distributed, 'Guild totals do not match the block');

    const expected = rewarded_ads ? 'chibitales-guild-v2' : 'chibitales-guild-v1';
    check(format === expected, 'Unknown guild format');
    const fields = [format, height, guests, guild_credit, guild_opening, reserve, personal_root, journal_root];
    if (rewarded_ads) fields.push(rewarded_ads);
    check(sha256d(fields.join('\n')) === block.reward_root, 'Guild proof mismatch');

    // The legacy journal commits to PHP json_encode's field order and escapes.
    const journal = JSON.stringify(movements).replace(/[\/\u0080-\uffff]/g, character =>
        character === '/' ? '\\/' : '\\u' + character.charCodeAt(0).toString(16).padStart(4, '0')
    );
    check(sha256d(journal) === journal_root, 'Guild journal mismatch');
    return { format, height, guests, guild_credit, guild_opening, reserve, personal_root, journal_root, rewarded_ads, movements };
}

export function entryFromReceipt(source) {
    const header = headerFrom(source);
    const guild = guildFrom(header, source.guild);
    // Commit to the receipt, including original movements. Retain only its digest and the public header.
    const receipt_sha3_384 = sha3(canonical(['chibitales-tree-receipt-v1', header, guild]));
    return { ...header, receipt_sha3_384 };
}

const EMPTY_HISTORY = sha3('chibitales-tree-history-v1');

export function summarize(entries, previous, genesis) {
    let head = previous?.blocks.at(-1);
    let issued = previous?.issued_seeds ?? 0;
    let distributed = previous?.distributed_seeds ?? 0;
    let history = previous?.history_sha3_384 ?? EMPTY_HISTORY;

    for (const entry of entries) {
        const header = headerFrom(entry);
        const height = head ? head.height + 1 : 0;
        check(header.height === height, 'Missing or duplicate block at height ' + height);
        check(header.previous_hash === (head?.block_hash ?? ZERO), 'Broken block link at height ' + height);
        check(head ? header.closed_at === head.closed_at + INTERVAL : header.block_hash === genesis,
            'Invalid genesis hash or block time at height ' + height);
        check(isHex(entry.receipt_sha3_384, 96), 'Invalid SHA3-384 receipt hash');
        check(Object.keys(entry).length === Object.keys(header).length + 1, 'Unexpected fields in public entry');
        check(header.subsidy <= CAP - issued, 'Issuance exceeds the cap');
        issued += header.subsidy;
        distributed += header.distributed;
        history = sha3(Buffer.concat([Buffer.from(history, 'hex'), Buffer.from(entry.receipt_sha3_384, 'hex')]));
        head = header;
    }

    return { issued_seeds: issued, distributed_seeds: distributed, history_sha3_384: history };
}

export function createSource(endpoint = SOURCE) {
    async function get(action, height) {
        const url = new URL(endpoint);
        url.searchParams.set('action', action);
        if (height !== undefined) url.searchParams.set('height', String(height));

        for (let attempt = 0; ; attempt++) {
            let response;
            try {
                response = await fetch(url, {
                    redirect: 'error',
                    headers: { accept: 'application/json' },
                    signal: AbortSignal.timeout(20_000),
                });
            } catch (error) {
                if (attempt === 2) throw error;
            }
            if (response?.ok) {
                const result = await response.json();
                check(result?.success === true && isObject(result.data), 'Invalid response from the Tree');
                return result.data;
            }
            await response?.body?.cancel();
            const retryable = !response || response.status === 429 || response.status >= 500;
            if (attempt === 2 || !retryable) throw new Error('Tree HTTP ' + response?.status);
            const retryAfter = Number(response?.headers.get('retry-after'));
            await delay(Math.max(1000 * 2 ** attempt, Math.min(30_000, (retryAfter || 0) * 1000)));
        }
    }

    return {
        async status() {
            const status = await get('ct_tree_status');
            const { height, issued, distributed } = status;
            check([height, issued, distributed].every(uint) && height > 0 && issued <= CAP && distributed <= issued,
                'Invalid public Tree counters');
            return { height, issued, distributed };
        },
        async entry(height) {
            const receipt = await get('ct_tree_block', height);
            const entry = entryFromReceipt(receipt);
            check(entry.height === height, 'Unexpected receipt height');
            return entry;
        },
    };
}

export async function* readEntries(source, start, end) {
    const batchSize = 3;
    for (let height = start; height < end; height += batchSize) {
        const count = Math.min(batchSize, end - height);
        const heights = Array.from({ length: count }, (_, index) => height + index);
        yield* await Promise.all(heights.map(next => source.entry(next)));
        if (height + count < end) await delay(250);
    }
}
