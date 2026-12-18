// @ts-expect-error bun:test is a runtime-only module; svelte-check doesn't ship types
import { describe, expect, test } from 'bun:test';
import { qrMatrix, qrSvgPath } from './qr-code';

const render = (matrix: boolean[][]) => matrix.map((row) => row.map((dark) => (dark ? '#' : '.')).join(''));

// "hello" in byte mode, error correction M, mask 0, as other QR encoders draw it.
const HELLO_MASK_0 = [
  '#######..##...#######',
  '#.....#.##....#.....#',
  '#.###.#..#.##.#.###.#',
  '#.###.#...##..#.###.#',
  '#.###.#.##..#.#.###.#',
  '#.....#.....#.#.....#',
  '#######.#.#.#.#######',
  '..........###........',
  '#.#.#.#..#.#....#..#.',
  '..#.##....#...#....##',
  '.#.#..#.###.#...#####',
  '##..#.........#....#.',
  '.##.#.##..#.#.#.#....',
  '........####.#.#..###',
  '#######...##.###..###',
  '#.....#...####.##....',
  '#.###.#.#.##.###...##',
  '#.###.#..#....##..##.',
  '#.###.#.###.#...#.#.#',
  '#.....#..#....#.#..#.',
  '#######.###.#.##...##',
];

const FINDER = ['#######', '#.....#', '#.###.#', '#.###.#', '#.###.#', '#.....#', '#######'];

function finderAt(matrix: boolean[][], top: number, left: number): string[] {
  return render(matrix.slice(top, top + 7).map((row) => row.slice(left, left + 7)));
}

describe('qrMatrix', () => {
  test('draws a known code module for module', () => {
    expect(render(qrMatrix('hello', 0))).toEqual(HELLO_MASK_0);
  });

  test('picks the smallest version that holds the text', () => {
    expect(qrMatrix('hello')).toHaveLength(21);
    // A confirmation link: origin, path and a 22 + 43 character fragment.
    const link = `https://openkey.xyz/approve/x#${'a'.repeat(22)}.${'b'.repeat(43)}`;
    expect(qrMatrix(link)).toHaveLength(41);
    expect(qrMatrix('x'.repeat(500))).toHaveLength(85);
  });

  test('has the three finder patterns and the timing lines', () => {
    const matrix = qrMatrix(`https://openkey.xyz/approve/x#${'a'.repeat(22)}.${'b'.repeat(43)}`);
    const size = matrix.length;
    expect(finderAt(matrix, 0, 0)).toEqual(FINDER);
    expect(finderAt(matrix, 0, size - 7)).toEqual(FINDER);
    expect(finderAt(matrix, size - 7, 0)).toEqual(FINDER);
    for (let i = 8; i < size - 8; i++) {
      expect(matrix[6]![i]).toBe(i % 2 === 0);
      expect(matrix[i]![6]).toBe(i % 2 === 0);
    }
  });

  test('is the same for the same text', () => {
    expect(render(qrMatrix('same text'))).toEqual(render(qrMatrix('same text')));
  });

  test('refuses text too long for any version', () => {
    expect(() => qrMatrix('x'.repeat(3000))).toThrow();
  });
});

describe('qrSvgPath', () => {
  test('one square per dark module, inside a quiet zone', () => {
    const matrix = qrMatrix('hello');
    const dark = matrix.flat().filter(Boolean).length;
    const { path, size } = qrSvgPath('hello');
    expect(size).toBe(21 + 8);
    expect(path.match(/h1v1h-1z/g)).toHaveLength(dark);
    expect(path.startsWith('M4,4h1v1h-1z')).toBe(true);
  });
});
