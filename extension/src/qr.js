const SVG_NS = 'http://www.w3.org/2000/svg';
const FORMAT_MASK = 0x5412;
const FORMAT_BCH_POLY = 0x537;
const VERSION_BCH_POLY = 0x1f25;
const ECC_LEVEL_L_BITS = 0b01;

// ISO/IEC 18004 Versions 1..10, ECC Level L
const VERSION_SPECS = [
    { version: 1, totalCodewords: 26, ecPerBlock: 7, numBlocks: 1, alignment: [] },
    { version: 2, totalCodewords: 44, ecPerBlock: 10, numBlocks: 1, alignment: [6, 18] },
    { version: 3, totalCodewords: 70, ecPerBlock: 15, numBlocks: 1, alignment: [6, 22] },
    { version: 4, totalCodewords: 100, ecPerBlock: 20, numBlocks: 1, alignment: [6, 26] },
    { version: 5, totalCodewords: 134, ecPerBlock: 26, numBlocks: 1, alignment: [6, 30] },
    { version: 6, totalCodewords: 172, ecPerBlock: 18, numBlocks: 2, alignment: [6, 34] },
    { version: 7, totalCodewords: 196, ecPerBlock: 20, numBlocks: 2, alignment: [6, 22, 38] },
    { version: 8, totalCodewords: 242, ecPerBlock: 24, numBlocks: 2, alignment: [6, 24, 42] },
    { version: 9, totalCodewords: 292, ecPerBlock: 30, numBlocks: 2, alignment: [6, 26, 46] },
    { version: 10, totalCodewords: 346, ecPerBlock: 18, numBlocks: 4, alignment: [6, 28, 50] },
];

const MAX_V10_BYTE_CAPACITY = 271;

function getDataCodewordCount(spec) {
    return spec.totalCodewords - spec.ecPerBlock * spec.numBlocks;
}

function getByteCapacity(spec) {
    const countBits = spec.version <= 9 ? 8 : 16;
    const dataBits = getDataCodewordCount(spec) * 8;
    return Math.floor((dataBits - 4 - countBits) / 8);
}

function selectVersionSpec(byteLength) {
    for (const spec of VERSION_SPECS) {
        if (byteLength <= getByteCapacity(spec)) {
            return spec;
        }
    }
    throw new Error(
        `QR input too long (${byteLength} UTF-8 bytes; maximum supported is ${MAX_V10_BYTE_CAPACITY} bytes for Version 10-L)`,
    );
}

function appendBits(bitBuffer, value, length) {
    for (let i = length - 1; i >= 0; i -= 1) {
        bitBuffer.push((value >>> i) & 1);
    }
}

function buildDataCodewords(bytes, spec) {
    const dataCapacityBytes = getDataCodewordCount(spec);
    const dataCapacityBits = dataCapacityBytes * 8;
    const countBits = spec.version <= 9 ? 8 : 16;
    const bits = [];

    appendBits(bits, 0b0100, 4);
    appendBits(bits, bytes.length, countBits);
    for (let i = 0; i < bytes.length; i += 1) {
        appendBits(bits, bytes[i], 8);
    }

    const terminatorLen = Math.min(4, dataCapacityBits - bits.length);
    appendBits(bits, 0, terminatorLen);

    while (bits.length % 8 !== 0) {
        bits.push(0);
    }

    let padToggle = 0;
    while (bits.length < dataCapacityBits) {
        appendBits(bits, padToggle === 0 ? 0xec : 0x11, 8);
        padToggle ^= 1;
    }

    const codewords = new Uint8Array(dataCapacityBytes);
    for (let i = 0; i < dataCapacityBytes; i += 1) {
        let byte = 0;
        const base = i * 8;
        for (let b = 0; b < 8; b += 1) {
            byte = (byte << 1) | bits[base + b];
        }
        codewords[i] = byte;
    }
    return codewords;
}

function gfMul(a, b) {
    let res = 0;
    let x = a & 0xff;
    let y = b & 0xff;
    while (y > 0) {
        if ((y & 1) !== 0) {
            res ^= x;
        }
        x <<= 1;
        if ((x & 0x100) !== 0) {
            x ^= 0x11d;
        }
        y >>>= 1;
    }
    return res;
}

function rsComputeDivisor(degree) {
    const divisor = new Uint8Array(degree);
    divisor[degree - 1] = 1;
    let root = 1;
    for (let i = 0; i < degree; i += 1) {
        for (let j = 0; j < degree; j += 1) {
            divisor[j] = gfMul(divisor[j], root);
            if (j + 1 < degree) {
                divisor[j] ^= divisor[j + 1];
            }
        }
        root = gfMul(root, 0x02);
    }
    return divisor;
}

function rsComputeRemainder(data, divisor) {
    const rem = new Uint8Array(divisor.length);
    for (let i = 0; i < data.length; i += 1) {
        const factor = data[i] ^ rem[0];
        for (let j = 0; j < rem.length - 1; j += 1) {
            rem[j] = rem[j + 1];
        }
        rem[rem.length - 1] = 0;
        for (let j = 0; j < divisor.length; j += 1) {
            rem[j] ^= gfMul(divisor[j], factor);
        }
    }
    return rem;
}

function buildFinalCodewords(dataCodewords, spec) {
    const { totalCodewords, ecPerBlock, numBlocks } = spec;
    const numShortBlocks = numBlocks - (totalCodewords % numBlocks);
    const shortBlockLen = Math.floor(totalCodewords / numBlocks);
    const shortDataLen = shortBlockLen - ecPerBlock;
    const divisor = rsComputeDivisor(ecPerBlock);

    const dataBlocks = [];
    const eccBlocks = [];
    let offset = 0;

    for (let i = 0; i < numBlocks; i += 1) {
        const blockDataLen = shortDataLen + (i < numShortBlocks ? 0 : 1);
        const blockData = dataCodewords.subarray(offset, offset + blockDataLen);
        offset += blockDataLen;
        dataBlocks.push(blockData);
        eccBlocks.push(rsComputeRemainder(blockData, divisor));
    }

    const result = new Uint8Array(totalCodewords);
    let outIdx = 0;
    const maxDataLen = shortDataLen + (numShortBlocks < numBlocks ? 1 : 0);

    for (let col = 0; col < maxDataLen; col += 1) {
        for (let blk = 0; blk < numBlocks; blk += 1) {
            if (col < dataBlocks[blk].length) {
                result[outIdx] = dataBlocks[blk][col];
                outIdx += 1;
            }
        }
    }
    for (let col = 0; col < ecPerBlock; col += 1) {
        for (let blk = 0; blk < numBlocks; blk += 1) {
            result[outIdx] = eccBlocks[blk][col];
            outIdx += 1;
        }
    }
    return result;
}

function setFunctionModule(modules, isFunction, row, col, isDark) {
    modules[row][col] = isDark;
    isFunction[row][col] = true;
}

function drawFinderPattern(modules, isFunction, size, centerRow, centerCol) {
    for (let dy = -4; dy <= 4; dy += 1) {
        const row = centerRow + dy;
        if (row < 0 || row >= size) {
            continue;
        }
        for (let dx = -4; dx <= 4; dx += 1) {
            const col = centerCol + dx;
            if (col < 0 || col >= size) {
                continue;
            }
            const dist = Math.max(Math.abs(dx), Math.abs(dy));
            setFunctionModule(modules, isFunction, row, col, dist !== 2 && dist !== 4);
        }
    }
}

function drawAlignmentPattern(modules, isFunction, centerRow, centerCol) {
    for (let dy = -2; dy <= 2; dy += 1) {
        for (let dx = -2; dx <= 2; dx += 1) {
            const dist = Math.max(Math.abs(dx), Math.abs(dy));
            setFunctionModule(modules, isFunction, centerRow + dy, centerCol + dx, dist !== 1);
        }
    }
}

function computeFormatBits(mask) {
    const data = (ECC_LEVEL_L_BITS << 3) | (mask & 0x7);
    let rem = data;
    for (let i = 0; i < 10; i += 1) {
        rem = (rem << 1) ^ ((rem >>> 9) * FORMAT_BCH_POLY);
    }
    return ((data << 10) | rem) ^ FORMAT_MASK;
}

function drawFormatBits(modules, isFunction, size, mask) {
    const bits = computeFormatBits(mask);

    for (let i = 0; i <= 5; i += 1) {
        setFunctionModule(modules, isFunction, i, 8, ((bits >>> i) & 1) !== 0);
    }
    setFunctionModule(modules, isFunction, 7, 8, ((bits >>> 6) & 1) !== 0);
    setFunctionModule(modules, isFunction, 8, 8, ((bits >>> 7) & 1) !== 0);
    setFunctionModule(modules, isFunction, 8, 7, ((bits >>> 8) & 1) !== 0);
    for (let i = 9; i < 15; i += 1) {
        setFunctionModule(modules, isFunction, 8, 14 - i, ((bits >>> i) & 1) !== 0);
    }

    for (let i = 0; i < 8; i += 1) {
        setFunctionModule(modules, isFunction, 8, size - 1 - i, ((bits >>> i) & 1) !== 0);
    }
    for (let i = 8; i < 15; i += 1) {
        setFunctionModule(modules, isFunction, size - 15 + i, 8, ((bits >>> i) & 1) !== 0);
    }
    setFunctionModule(modules, isFunction, size - 8, 8, true);
}

function computeVersionBits(version) {
    let rem = version;
    for (let i = 0; i < 12; i += 1) {
        rem = (rem << 1) ^ ((rem >>> 11) * VERSION_BCH_POLY);
    }
    return (version << 12) | rem;
}

function drawVersionBits(modules, isFunction, size, version) {
    if (version < 7) {
        return;
    }
    const bits = computeVersionBits(version);
    for (let i = 0; i < 18; i += 1) {
        const isDark = ((bits >>> i) & 1) !== 0;
        const a = size - 11 + (i % 3);
        const b = Math.floor(i / 3);
        setFunctionModule(modules, isFunction, a, b, isDark);
        setFunctionModule(modules, isFunction, b, a, isDark);
    }
}

function drawFunctionPatterns(modules, isFunction, spec, size) {
    for (let i = 0; i < size; i += 1) {
        setFunctionModule(modules, isFunction, 6, i, i % 2 === 0);
        setFunctionModule(modules, isFunction, i, 6, i % 2 === 0);
    }

    drawFinderPattern(modules, isFunction, size, 3, 3);
    drawFinderPattern(modules, isFunction, size, 3, size - 4);
    drawFinderPattern(modules, isFunction, size, size - 4, 3);

    const coords = spec.alignment;
    const count = coords.length;
    for (let i = 0; i < count; i += 1) {
        for (let j = 0; j < count; j += 1) {
            const overlapsFinder =
                (i === 0 && j === 0) ||
                (i === 0 && j === count - 1) ||
                (i === count - 1 && j === 0);
            if (!overlapsFinder) {
                drawAlignmentPattern(modules, isFunction, coords[i], coords[j]);
            }
        }
    }

    drawVersionBits(modules, isFunction, size, spec.version);
    drawFormatBits(modules, isFunction, size, 0);
}

function placeDataCodewords(modules, isFunction, size, codewords) {
    const totalBits = codewords.length * 8;
    let bitIdx = 0;

    for (let right = size - 1; right >= 1; right -= 2) {
        if (right === 6) {
            right = 5;
        }
        const upward = ((right + 1) & 2) === 0;
        for (let vert = 0; vert < size; vert += 1) {
            const row = upward ? size - 1 - vert : vert;
            for (let j = 0; j < 2; j += 1) {
                const col = right - j;
                if (!isFunction[row][col] && bitIdx < totalBits) {
                    const isDark = ((codewords[bitIdx >>> 3] >>> (7 - (bitIdx & 7))) & 1) !== 0;
                    modules[row][col] = isDark;
                    bitIdx += 1;
                }
            }
        }
    }
}

function shouldMask(mask, r, c) {
    switch (mask) {
        case 0: return (r + c) % 2 === 0;
        case 1: return r % 2 === 0;
        case 2: return c % 3 === 0;
        case 3: return (r + c) % 3 === 0;
        case 4: return (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0;
        case 5: return ((r * c) % 2) + ((r * c) % 3) === 0;
        case 6: return (((r * c) % 2) + ((r * c) % 3)) % 2 === 0;
        case 7: return (((r + c) % 2) + ((r * c) % 3)) % 2 === 0;
        default: return false;
    }
}

function applyMask(modules, isFunction, size, mask) {
    for (let r = 0; r < size; r += 1) {
        for (let c = 0; c < size; c += 1) {
            if (!isFunction[r][c] && shouldMask(mask, r, c)) {
                modules[r][c] = !modules[r][c];
            }
        }
    }
}

function computePenaltyScore(modules, size) {
    let penalty = 0;

    for (let r = 0; r < size; r += 1) {
        let runColor = modules[r][0];
        let runLen = 1;
        for (let c = 1; c < size; c += 1) {
            if (modules[r][c] === runColor) {
                runLen += 1;
            } else {
                if (runLen >= 5) {
                    penalty += runLen - 2;
                }
                runColor = modules[r][c];
                runLen = 1;
            }
        }
        if (runLen >= 5) {
            penalty += runLen - 2;
        }
    }

    for (let c = 0; c < size; c += 1) {
        let runColor = modules[0][c];
        let runLen = 1;
        for (let r = 1; r < size; r += 1) {
            if (modules[r][c] === runColor) {
                runLen += 1;
            } else {
                if (runLen >= 5) {
                    penalty += runLen - 2;
                }
                runColor = modules[r][c];
                runLen = 1;
            }
        }
        if (runLen >= 5) {
            penalty += runLen - 2;
        }
    }

    for (let r = 0; r < size - 1; r += 1) {
        for (let c = 0; c < size - 1; c += 1) {
            const v = modules[r][c];
            if (v === modules[r][c + 1] && v === modules[r + 1][c] && v === modules[r + 1][c + 1]) {
                penalty += 3;
            }
        }
    }

    for (let r = 0; r < size; r += 1) {
        const row = modules[r];
        for (let c = 0; c <= size - 11; c += 1) {
            const matchA =
                row[c] && !row[c + 1] && row[c + 2] && row[c + 3] && row[c + 4] &&
                !row[c + 5] && row[c + 6] && !row[c + 7] && !row[c + 8] && !row[c + 9] && !row[c + 10];
            const matchB =
                !row[c] && !row[c + 1] && !row[c + 2] && !row[c + 3] && row[c + 4] &&
                !row[c + 5] && row[c + 6] && row[c + 7] && row[c + 8] && !row[c + 9] && row[c + 10];
            if (matchA || matchB) {
                penalty += 40;
            }
        }
    }

    for (let c = 0; c < size; c += 1) {
        for (let r = 0; r <= size - 11; r += 1) {
            const matchA =
                modules[r][c] && !modules[r + 1][c] && modules[r + 2][c] && modules[r + 3][c] &&
                modules[r + 4][c] && !modules[r + 5][c] && modules[r + 6][c] && !modules[r + 7][c] &&
                !modules[r + 8][c] && !modules[r + 9][c] && !modules[r + 10][c];
            const matchB =
                !modules[r][c] && !modules[r + 1][c] && !modules[r + 2][c] && !modules[r + 3][c] &&
                modules[r + 4][c] && !modules[r + 5][c] && modules[r + 6][c] && modules[r + 7][c] &&
                modules[r + 8][c] && !modules[r + 9][c] && modules[r + 10][c];
            if (matchA || matchB) {
                penalty += 40;
            }
        }
    }

    let dark = 0;
    for (let r = 0; r < size; r += 1) {
        for (let c = 0; c < size; c += 1) {
            if (modules[r][c]) {
                dark += 1;
            }
        }
    }
    const total = size * size;
    const diff = Math.abs(dark * 20 - total * 10);
    const k = diff === 0 ? 0 : Math.floor((diff - 1) / total);
    penalty += k * 10;

    return penalty;
}

export function encodeQrMatrix(text) {
    if (typeof text !== 'string' || text.length === 0) {
        throw new Error('QR input must be a non-empty string');
    }

    const bytes = new TextEncoder().encode(text);
    if (bytes.length === 0) {
        throw new Error('QR input must be a non-empty string');
    }

    const spec = selectVersionSpec(bytes.length);
    const size = 17 + 4 * spec.version;
    const dataCodewords = buildDataCodewords(bytes, spec);
    const finalCodewords = buildFinalCodewords(dataCodewords, spec);

    const modules = Array.from({ length: size }, () => Array(size).fill(false));
    const isFunction = Array.from({ length: size }, () => Array(size).fill(false));

    drawFunctionPatterns(modules, isFunction, spec, size);
    placeDataCodewords(modules, isFunction, size, finalCodewords);

    let bestMask = 0;
    let bestPenalty = Infinity;
    for (let mask = 0; mask < 8; mask += 1) {
        applyMask(modules, isFunction, size, mask);
        drawFormatBits(modules, isFunction, size, mask);
        const penalty = computePenaltyScore(modules, size);
        if (penalty < bestPenalty) {
            bestPenalty = penalty;
            bestMask = mask;
        }
        applyMask(modules, isFunction, size, mask);
    }

    applyMask(modules, isFunction, size, bestMask);
    drawFormatBits(modules, isFunction, size, bestMask);

    return {
        version: spec.version,
        size,
        modules,
    };
}

export function createQrSvgElement(text, {
    doc = globalThis.document,
    quietZone = 4,
    pixelSize = 188,
} = {}) {
    if (!doc || typeof doc.createElementNS !== 'function') {
        throw new Error('A DOM document with createElementNS is required to create an SVG QR element');
    }
    const qz = Number.isInteger(quietZone) && quietZone >= 0 ? quietZone : 4;
    const px = Number.isFinite(pixelSize) && pixelSize > 0 ? pixelSize : 188;

    const { size, modules } = encodeQrMatrix(text);
    const viewSize = size + qz * 2;

    const svg = doc.createElementNS(SVG_NS, 'svg');
    svg.setAttribute('xmlns', SVG_NS);
    svg.setAttribute('viewBox', `0 0 ${viewSize} ${viewSize}`);
    svg.setAttribute('width', String(px));
    svg.setAttribute('height', String(px));
    svg.setAttribute('shape-rendering', 'crispEdges');
    svg.setAttribute('role', 'img');
    svg.setAttribute('aria-label', 'Pairing QR code');

    const bg = doc.createElementNS(SVG_NS, 'rect');
    bg.setAttribute('width', String(viewSize));
    bg.setAttribute('height', String(viewSize));
    bg.setAttribute('fill', '#ffffff');
    svg.appendChild(bg);

    const pathParts = [];
    for (let r = 0; r < size; r += 1) {
        const row = modules[r];
        let c = 0;
        while (c < size) {
            if (!row[c]) {
                c += 1;
                continue;
            }
            const start = c;
            while (c < size && row[c]) {
                c += 1;
            }
            const runLen = c - start;
            pathParts.push(`M${start + qz},${r + qz}h${runLen}v1h-${runLen}z`);
        }
    }

    const path = doc.createElementNS(SVG_NS, 'path');
    path.setAttribute('d', pathParts.join(''));
    path.setAttribute('fill', '#000000');
    svg.appendChild(path);

    return svg;
}
