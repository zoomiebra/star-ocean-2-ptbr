using System;
using System.IO;
using System.Text;
using System.Collections.Generic;
using System.Globalization;
using System.Security.Cryptography;

namespace SO2Tools
{
    class Program
    {
        // ============================================================
        // 1. Yellow Book MODE2/2352 Form 1 EDC + Reed-Solomon ECC
        // ============================================================
        static readonly uint[] EdcLut = new uint[256];
        static readonly byte[] EccFLut = new byte[256];
        static readonly byte[] EccBLut = new byte[256];

        static Program()
        {
            for (uint i = 0; i < 256; i++)
            {
                uint edc = i;
                for (int j = 0; j < 8; j++)
                    edc = (edc >> 1) ^ ((edc & 1) != 0 ? 0xD8018001u : 0u);
                EdcLut[i] = edc;

                uint j2 = (i << 1) ^ ((i & 0x80) != 0 ? 0x11Du : 0u);
                EccFLut[i] = (byte)j2;
                EccBLut[i ^ j2] = (byte)i;
            }
        }

        static uint ComputeEdc(byte[] buf, int start, int len)
        {
            uint edc = 0;
            for (int i = 0; i < len; i++)
                edc = (edc >> 8) ^ EdcLut[(edc ^ buf[start + i]) & 0xFF];
            return edc;
        }

        static void ComputeEccBlock(byte[] src, int majorCount, int minorCount, int majorMult, int minorInc, byte[] dst, int dstOff)
        {
            int size = majorCount * minorCount;
            for (int major = 0; major < majorCount; major++)
            {
                int index = (major >> 1) * majorMult + (major & 1);
                byte eccA = 0, eccB = 0;
                for (int minor = 0; minor < minorCount; minor++)
                {
                    byte temp = src[index];
                    index += minorInc;
                    if (index >= size) index -= size;
                    eccA ^= temp;
                    eccB ^= temp;
                    eccA = EccFLut[eccA];
                }
                eccA = EccBLut[EccFLut[eccA] ^ eccB];
                dst[dstOff + major] = eccA;
                dst[dstOff + major + majorCount] = (byte)(eccA ^ eccB);
            }
        }

        static void WriteMode2Form1Sector(FileStream fs, int lba, byte[] userData, int userOff)
        {
            byte[] raw = new byte[2352];
            fs.Seek((long)lba * 2352, SeekOrigin.Begin);
            int read = fs.Read(raw, 0, 2352);
            if (read != 2352)
                throw new Exception("Failed reading raw sector at LBA " + lba);

            // Ensure valid MODE2 Form 1 subheader (00 00 08 00 00 00 08 00) if writing into previously empty tail
            if (raw[18] == 0 && raw[22] == 0)
            {
                raw[16] = 0x00; raw[17] = 0x00; raw[18] = 0x08; raw[19] = 0x00;
                raw[20] = 0x00; raw[21] = 0x00; raw[22] = 0x08; raw[23] = 0x00;
            }

            int copyLen = Math.Min(2048, userData.Length - userOff);
            Array.Clear(raw, 24, 2048);
            if (copyLen > 0)
                Buffer.BlockCopy(userData, userOff, raw, 24, copyLen);

            uint edc = ComputeEdc(raw, 16, 2056);
            raw[2072] = (byte)(edc & 0xFF);
            raw[2073] = (byte)((edc >> 8) & 0xFF);
            raw[2074] = (byte)((edc >> 16) & 0xFF);
            raw[2075] = (byte)((edc >> 24) & 0xFF);

            byte[] eccSrc = new byte[2236];
            Buffer.BlockCopy(raw, 16, eccSrc, 4, 2060);
            byte[] eccCalc = new byte[276];
            ComputeEccBlock(eccSrc, 86, 24, 2, 86, eccCalc, 0);
            Buffer.BlockCopy(eccCalc, 0, eccSrc, 2064, 172);
            ComputeEccBlock(eccSrc, 52, 43, 86, 88, eccCalc, 172);
            Buffer.BlockCopy(eccCalc, 0, raw, 2076, 276);

            fs.Seek((long)lba * 2352, SeekOrigin.Begin);
            fs.Write(raw, 0, 2352);
        }

        static byte[] ReadSectors(FileStream fs, int lba, int count)
        {
            byte[] buf = new byte[count * 2048];
            for (int s = 0; s < count; s++)
            {
                fs.Seek((long)(lba + s) * 2352 + 24, SeekOrigin.Begin);
                fs.Read(buf, s * 2048, 2048);
            }
            return buf;
        }

        static void WriteSectors(FileStream fs, int lba, byte[] data, int sectorCount)
        {
            for (int s = 0; s < sectorCount; s++)
                WriteMode2Form1Sector(fs, lba + s, data, s * 2048);
        }

        // ============================================================
        // 2. SO2.BIN Encrypted TOC (LBA 300..311) & Relocation
        // ============================================================
        const int So2BinEndLba = 236381; // 300 + 483493888/2048
        static int FromBcd(int b) { return ((b >> 4) * 10) + (b & 0xF); }
        static int ToBcd(int v) { return ((v / 10) << 4) | (v % 10); }

        class TocEntry
        {
            public int Id;
            public int Lba;
            public int Sectors;
            public uint RawWord;
            public byte RawByte;
        }

        static TocEntry[] ReadToc(FileStream fs, out int nextFreeLba)
        {
            byte[] toc = ReadSectors(fs, 300, 12);
            uint key = 0x13578642u, t0 = 0x13578642u;
            TocEntry[] entries = new TocEntry[4608];
            nextFreeLba = 0;
            for (int i = 0; i < 4608; i++)
            {
                uint w = BitConverter.ToUInt32(toc, i * 4) ^ key;
                key ^= (key << 1);
                byte b = (byte)(toc[18432 + i] ^ (key & 0xFF));
                key = (~key) ^ t0;

                TocEntry e = new TocEntry { Id = i, RawWord = w, RawByte = b };
                if (i > 0 && w != 0)
                {
                    int m = FromBcd((int)(w & 0xFF));
                    int s = FromBcd((int)((w >> 8) & 0xFF));
                    int f = FromBcd((int)((w >> 16) & 0xFF));
                    int hi = (int)((w >> 24) & 0xFF);
                    e.Lba = (m * 60 + s) * 75 + f - 150;
                    e.Sectors = b + hi * 256;
                    if (e.Lba + e.Sectors > nextFreeLba)
                        nextFreeLba = e.Lba + e.Sectors;
                }
                entries[i] = e;
            }
            if (entries[0].RawWord != 0x34829314u)
                throw new Exception("Invalid SO2.BIN TOC magic: 0x" + entries[0].RawWord.ToString("X8"));
            return entries;
        }

        static void WriteToc(FileStream fs, TocEntry[] entries)
        {
            byte[] toc = new byte[12 * 2048];
            uint key = 0x13578642u, t0 = 0x13578642u;
            for (int i = 0; i < 4608; i++)
            {
                uint w = entries[i].RawWord;
                byte b = entries[i].RawByte;
                if (i > 0 && entries[i].Sectors > 0)
                {
                    int totalFrames = entries[i].Lba + 150;
                    int f = totalFrames % 75;
                    int totalSec = totalFrames / 75;
                    int s = totalSec % 60;
                    int m = totalSec / 60;
                    int hi = (entries[i].Sectors >> 8) & 0xFF;
                    b = (byte)(entries[i].Sectors & 0xFF);
                    w = (uint)(ToBcd(m) | (ToBcd(s) << 8) | (ToBcd(f) << 16) | (hi << 24));
                }
                uint encW = w ^ key;
                toc[i * 4 + 0] = (byte)(encW & 0xFF);
                toc[i * 4 + 1] = (byte)((encW >> 8) & 0xFF);
                toc[i * 4 + 2] = (byte)((encW >> 16) & 0xFF);
                toc[i * 4 + 3] = (byte)((encW >> 24) & 0xFF);
                key ^= (key << 1);
                toc[18432 + i] = (byte)(b ^ (key & 0xFF));
                key = (~key) ^ t0;
            }
            WriteSectors(fs, 300, toc, 12);
        }

        static bool WriteFileWithRelocation(FileStream fs, TocEntry[] toc, int fileId, byte[] data, ref int nextFreeLba)
        {
            var e = toc[fileId];
            int neededSectors = (data.Length + 2047) / 2048;
            if (neededSectors <= e.Sectors)
            {
                WriteSectors(fs, e.Lba, data, e.Sectors);
                return false; // in-place
            }
            if (nextFreeLba + neededSectors > So2BinEndLba)
                throw new Exception(string.Format("Out of free space in SO2.BIN relocating File {0} ({1} secs needed)", fileId, neededSectors));
            int newLba = nextFreeLba;
            nextFreeLba += neededSectors;
            WriteSectors(fs, newLba, data, neededSectors);
            e.Lba = newLba;
            e.Sectors = neededSectors;
            return true; // TOC dirty
        }

        // ============================================================
        // 3. tri-Ace SLZ0 / SLZ1 / SLZ2 Decompressor & Compressor
        // ============================================================
        static byte[] DecompressSlzChunk(byte[] src, int offset, out int nextOff, out int type)
        {
            if (src[offset] != 'S' || src[offset + 1] != 'L' || src[offset + 2] != 'Z')
                throw new Exception("Not an SLZ header at 0x" + offset.ToString("X"));
            type = src[offset + 3];
            int decompSize = BitConverter.ToInt32(src, offset + 8);
            nextOff = BitConverter.ToInt32(src, offset + 12);
            byte[] dst = new byte[decompSize];
            if (type == 0)
            {
                Buffer.BlockCopy(src, offset + 16, dst, 0, Math.Min(decompSize, src.Length - offset - 16));
                return dst;
            }
            int ip = offset + 16, op = 0, flags = 0, bits = 1;
            while (op < decompSize && ip < src.Length)
            {
                if (--bits == 0) { flags = src[ip++]; bits = 8; }
                else flags >>= 1;

                if ((flags & 1) != 0)
                {
                    dst[op++] = src[ip++];
                }
                else
                {
                    if (ip + 1 >= src.Length) break;
                    int b0 = src[ip], b1 = src[ip + 1];
                    int dist = b0 | ((b1 & 0x0F) << 8);
                    int len = (b1 >> 4) + 3;
                    if (type == 1)
                    {
                        if (dist == 0) break;
                        ip += 2;
                        for (int k = 0; k < len && op < decompSize; k++)
                        {
                            dst[op] = dst[op - dist];
                            op++;
                        }
                    }
                    else if (type == 2)
                    {
                        if (len < 18)
                        {
                            ip += 2;
                            for (int k = 0; k < len && op < decompSize; k++)
                            {
                                dst[op] = dst[op - dist];
                                op++;
                            }
                        }
                        else
                        {
                            byte fill; int count;
                            if (dist < 256) { fill = src[ip + 2]; count = dist + 19; ip += 3; }
                            else { fill = (byte)(dist & 0xFF); count = (dist >> 8) + 3; ip += 2; }
                            for (int k = 0; k < count && op < decompSize; k++)
                                dst[op++] = fill;
                        }
                    }
                    else throw new Exception("Unsupported SLZ type " + type);
                }
            }
            return dst;
        }

        static byte[] CompressSlz(byte[] input, int type, bool hasNextChunk)
        {
            if (type == 0)
            {
                byte[] out0 = new byte[16 + input.Length];
                out0[0] = (byte)'S'; out0[1] = (byte)'L'; out0[2] = (byte)'Z'; out0[3] = 0;
                Buffer.BlockCopy(BitConverter.GetBytes(input.Length), 0, out0, 4, 4);
                Buffer.BlockCopy(BitConverter.GetBytes(input.Length), 0, out0, 8, 4);
                Buffer.BlockCopy(input, 0, out0, 16, input.Length);
                int padded0 = (out0.Length + 3) & ~3;
                Array.Resize(ref out0, padded0);
                if (hasNextChunk)
                    Buffer.BlockCopy(BitConverter.GetBytes(padded0), 0, out0, 12, 4);
                return out0;
            }

            int maxLzLen = (type == 1) ? 18 : 17;
            var body = new MemoryStream(input.Length);
            int[] head = new int[65536];
            int[] prev = new int[input.Length];
            for (int i = 0; i < head.Length; i++) head[i] = -1;

            int pos = 0;
            byte[] blockBuf = new byte[32];

            while (pos < input.Length)
            {
                byte flags = 0;
                int bLen = 0;
                for (int bit = 0; bit < 8 && pos < input.Length; bit++)
                {
                    int rleLen = 0;
                    if (type == 2)
                    {
                        byte v = input[pos];
                        int limit = Math.Min(274, input.Length - pos);
                        int k = 1;
                        while (k < limit && input[pos + k] == v) k++;
                        if (k >= 4) rleLen = k;
                    }

                    int bestLen = 0, bestDist = 0;
                    if (pos + 2 < input.Length)
                    {
                        int h = ((input[pos] << 8) ^ (input[pos + 1] << 4) ^ input[pos + 2]) & 0xFFFF;
                        int cand = head[h];
                        int tries = 0;
                        while (cand >= 0 && pos - cand <= 4095 && tries < 64)
                        {
                            int maxL = Math.Min(maxLzLen, input.Length - pos);
                            int m = 0;
                            while (m < maxL && input[cand + m] == input[pos + m]) m++;
                            if (m > bestLen)
                            {
                                bestLen = m;
                                bestDist = pos - cand;
                                if (bestLen == maxLzLen) break;
                            }
                            cand = prev[cand];
                            tries++;
                        }
                    }

                    if (type == 2 && rleLen >= 4 && rleLen >= bestLen + 1)
                    {
                        if (rleLen >= 19)
                        {
                            int d = rleLen - 19;
                            blockBuf[bLen++] = (byte)(d & 0xFF);
                            blockBuf[bLen++] = 0xF0;
                            blockBuf[bLen++] = input[pos];
                        }
                        else
                        {
                            int cntCode = rleLen - 3;
                            blockBuf[bLen++] = input[pos];
                            blockBuf[bLen++] = (byte)(0xF0 | (cntCode & 0x0F));
                        }
                        for (int k = 0; k < rleLen; k++) InsertHash(input, pos + k, head, prev);
                        pos += rleLen;
                    }
                    else if (bestLen >= 3)
                    {
                        int b0 = bestDist & 0xFF;
                        int b1 = ((bestDist >> 8) & 0x0F) | (((bestLen - 3) & 0x0F) << 4);
                        blockBuf[bLen++] = (byte)b0;
                        blockBuf[bLen++] = (byte)b1;
                        for (int k = 0; k < bestLen; k++) InsertHash(input, pos + k, head, prev);
                        pos += bestLen;
                    }
                    else
                    {
                        flags |= (byte)(1 << bit);
                        blockBuf[bLen++] = input[pos];
                        InsertHash(input, pos, head, prev);
                        pos++;
                    }
                }
                body.WriteByte(flags);
                body.Write(blockBuf, 0, bLen);
            }

            if (type == 1)
            {
                body.WriteByte(0x00);
                body.WriteByte(0x00);
                body.WriteByte(0x00);
            }

            byte[] comp = body.ToArray();
            int total = 16 + comp.Length;
            int padded = (total + 3) & ~3;
            byte[] res = new byte[padded];
            res[0] = (byte)'S'; res[1] = (byte)'L'; res[2] = (byte)'Z'; res[3] = (byte)type;
            Buffer.BlockCopy(BitConverter.GetBytes(comp.Length), 0, res, 4, 4);
            Buffer.BlockCopy(BitConverter.GetBytes(input.Length), 0, res, 8, 4);
            if (hasNextChunk)
                Buffer.BlockCopy(BitConverter.GetBytes(padded), 0, res, 12, 4);
            Buffer.BlockCopy(comp, 0, res, 16, comp.Length);

            // Mandatory round-trip verification
            int testNxt, testTyp;
            byte[] verify = DecompressSlzChunk(res, 0, out testNxt, out testTyp);
            if (verify.Length != input.Length)
                throw new Exception("SLZ round-trip length mismatch!");
            for (int i = 0; i < input.Length; i++)
                if (verify[i] != input[i])
                    throw new Exception("SLZ round-trip mismatch at byte 0x" + i.ToString("X"));
            return res;
        }

        static void InsertHash(byte[] data, int pos, int[] head, int[] prev)
        {
            if (pos + 2 < data.Length)
            {
                int h = ((data[pos] << 8) ^ (data[pos + 1] << 4) ^ data[pos + 2]) & 0xFFFF;
                prev[pos] = head[h];
                head[h] = pos;
            }
        }

        // ============================================================
        // 4. Master Font (File 14 ASCII + PT-BR 12px 1bpp VWF Glyphs)
        // ============================================================
        class GlyphDef
        {
            public char Ch;
            public byte Width;
            public string[] Rows;
        }

        class MasterGlyph
        {
            public byte Width;
            public byte[] Bitmap24;
        }

        static readonly GlyphDef[] PtBrGlyphs = new GlyphDef[]
        {
            new GlyphDef { Ch = 'á', Width = 6, Rows = new[] {
                "............","............","...#........","..#.........","............",
                ".###........","....#.......",".####.......","#...#.......","#..##.......",".##.#.......","............" } },
            new GlyphDef { Ch = 'à', Width = 6, Rows = new[] {
                "............","............",".#..........","..#.........","............",
                ".###........","....#.......",".####.......","#...#.......","#..##.......",".##.#.......","............" } },
            new GlyphDef { Ch = 'â', Width = 6, Rows = new[] {
                "............","............","..#.........",".#.#........","............",
                ".###........","....#.......",".####.......","#...#.......","#..##.......",".##.#.......","............" } },
            new GlyphDef { Ch = 'ã', Width = 6, Rows = new[] {
                "............","............",".#.#........","#.#.........","............",
                ".###........","....#.......",".####.......","#...#.......","#..##.......",".##.#.......","............" } },
            new GlyphDef { Ch = 'é', Width = 6, Rows = new[] {
                "............","............","...#........","..#.........","............",
                ".###........","#...#.......","#####.......","#...........","#...#.......",".###........","............" } },
            new GlyphDef { Ch = 'ê', Width = 6, Rows = new[] {
                "............","............","..#.........",".#.#........","............",
                ".###........","#...#.......","#####.......","#...........","#...#.......",".###........","............" } },
            new GlyphDef { Ch = 'í', Width = 4, Rows = new[] {
                "............","............","..#.........",".#..........","............",
                ".#..........",".#..........",".#..........",".#..........",".#..........",".#..........","............" } },
            new GlyphDef { Ch = 'ó', Width = 6, Rows = new[] {
                "............","............","...#........","..#.........","............",
                ".###........","#...#.......","#...#.......","#...#.......","#...#.......",".###........","............" } },
            new GlyphDef { Ch = 'ô', Width = 6, Rows = new[] {
                "............","............","..#.........",".#.#........","............",
                ".###........","#...#.......","#...#.......","#...#.......","#...#.......",".###........","............" } },
            new GlyphDef { Ch = 'õ', Width = 6, Rows = new[] {
                "............","............",".#.#........","#.#.........","............",
                ".###........","#...#.......","#...#.......","#...#.......","#...#.......",".###........","............" } },
            new GlyphDef { Ch = 'ú', Width = 6, Rows = new[] {
                "............","............","...#........","..#.........","............",
                "#...#.......","#...#.......","#...#.......","#...#.......","#..##.......",".##.#.......","............" } },
            new GlyphDef { Ch = 'ü', Width = 6, Rows = new[] {
                "............","............","............",".#.#........","............",
                "#...#.......","#...#.......","#...#.......","#...#.......","#..##.......",".##.#.......","............" } },
            new GlyphDef { Ch = 'ç', Width = 6, Rows = new[] {
                "............","............","............","............","............",
                ".###........","#...#.......","#...........","#...........","#...#.......",".###........","..#........." } },
            new GlyphDef { Ch = 'º', Width = 5, Rows = new[] {
                "............",".###........","#...#.......",".###........","............",
                ".###........","............","............","............","............","............","............" } },

            new GlyphDef { Ch = 'Á', Width = 8, Rows = new[] {
                "....#.......","...#........","...##.......","..#..#......","..#..#......",
                ".#....#.....",".######.....",".#....#.....",".#....#.....",".#....#.....",".#....#.....","............" } },
            new GlyphDef { Ch = 'À', Width = 8, Rows = new[] {
                "..#.........","...#........","...##.......","..#..#......","..#..#......",
                ".#....#.....",".######.....",".#....#.....",".#....#.....",".#....#.....",".#....#.....","............" } },
            new GlyphDef { Ch = 'Â', Width = 8, Rows = new[] {
                "...#........","..#.#.......","...##.......","..#..#......","..#..#......",
                ".#....#.....",".######.....",".#....#.....",".#....#.....",".#....#.....",".#....#.....","............" } },
            new GlyphDef { Ch = 'Ã', Width = 8, Rows = new[] {
                "..#.#.......",".#.#........","...##.......","..#..#......","..#..#......",
                ".#....#.....",".######.....",".#....#.....",".#....#.....",".#....#.....",".#....#.....","............" } },
            new GlyphDef { Ch = 'É', Width = 7, Rows = new[] {
                "...#........","..#.........","######......","#...........","#...........","#####.......",
                "#...........","#...........","#...........","#...........","######......","............" } },
            new GlyphDef { Ch = 'Ê', Width = 7, Rows = new[] {
                "..#.........",".#.#........","######......","#...........","#...........","#####.......",
                "#...........","#...........","#...........","#...........","######......","............" } },
            new GlyphDef { Ch = 'Í', Width = 4, Rows = new[] {
                "..#.........",".#..........","###.........",".#..........",".#..........",".#..........",
                ".#..........",".#..........",".#..........",".#..........","###.........","............" } },
            new GlyphDef { Ch = 'Ó', Width = 8, Rows = new[] {
                "....#.......","...#........","..####......",".#....#.....","#......#....","#......#....",
                "#......#....","#......#....","#......#....",".#....#.....","..####......","............" } },
            new GlyphDef { Ch = 'Ô', Width = 8, Rows = new[] {
                "...#........","..#.#.......","..####......",".#....#.....","#......#....","#......#....",
                "#......#....","#......#....","#......#....",".#....#.....","..####......","............" } },
            new GlyphDef { Ch = 'Õ', Width = 8, Rows = new[] {
                "..#.#.......",".#.#........","..####......",".#....#.....","#......#....","#......#....",
                "#......#....","#......#....","#......#....",".#....#.....","..####......","............" } },
            new GlyphDef { Ch = 'Ú', Width = 8, Rows = new[] {
                "....#.......","...#........","#......#....","#......#....","#......#....","#......#....",
                "#......#....","#......#....","#......#....",".#....#.....","..####......","............" } },
            new GlyphDef { Ch = 'Ü', Width = 8, Rows = new[] {
                "............","..#..#......","#......#....","#......#....","#......#....","#......#....",
                "#......#....","#......#....","#......#....",".#....#.....","..####......","............" } },
            new GlyphDef { Ch = 'Ç', Width = 8, Rows = new[] {
                "............","..####......",".#....#.....","#...........","#...........","#...........",
                "#...........","#...........","#...........",".#....#.....","..####......","...#........" } },
            new GlyphDef { Ch = 'ª', Width = 5, Rows = new[] {
                "............",".###........","....#.......",".####.......","#...#.......",
                ".####.......","............","............","............","............","............","............" } },
        };

        static byte[] RenderGlyphBytes(GlyphDef g)
        {
            byte[] res = new byte[24];
            for (int r = 0; r < 12; r++)
            {
                string row = g.Rows[r];
                byte hi = 0, lo = 0;
                for (int c = 0; c < 8 && c < row.Length; c++)
                    if (row[c] == '#') hi |= (byte)(1 << (7 - c));
                for (int c = 8; c < 16 && c < row.Length; c++)
                    if (row[c] == '#') lo |= (byte)(1 << (15 - c));
                res[r * 2 + 0] = lo;
                res[r * 2 + 1] = hi;
            }
            return res;
        }

        static Dictionary<char, MasterGlyph> MasterFontByChar;
        static Dictionary<string, char> MasterCharByBitmap;

        static void LoadMasterFont(FileStream fs, TocEntry[] toc)
        {
            if (MasterFontByChar != null) return;
            MasterFontByChar = new Dictionary<char, MasterGlyph>();
            MasterCharByBitmap = new Dictionary<string, char>();

            // Load File 14 chunk 1 (96 canonical ASCII glyphs 0x20..0x7F)
            var e14 = toc[14];
            byte[] raw14 = ReadSectors(fs, e14.Lba, e14.Sectors);
            int nxt, typ;
            DecompressSlzChunk(raw14, 0, out nxt, out typ);
            byte[] f14 = DecompressSlzChunk(raw14, nxt, out nxt, out typ);
            int ng14 = BitConverter.ToInt32(f14, 0);
            int gBase14 = (8 + ng14 + 3) & ~3;
            for (int i = 0; i < Math.Min(96, ng14); i++)
            {
                char ch = (char)(0x20 + i);
                byte w = f14[8 + i];
                byte[] bmp = new byte[24];
                Buffer.BlockCopy(f14, gBase14 + i * 24, bmp, 0, 24);
                MasterFontByChar[ch] = new MasterGlyph { Width = w, Bitmap24 = bmp };
                string key = BitConverter.ToString(bmp);
                if (!MasterCharByBitmap.ContainsKey(key)) MasterCharByBitmap[key] = ch;
            }

            // Also load corner quotes 「 (0xFD) and 」 (0xF6) and bullet • (0xEA) from File 3214 font
            var e3214 = toc[3214];
            byte[] raw3214 = ReadSectors(fs, e3214.Lba, e3214.Sectors);
            int off1 = BitConverter.ToInt32(raw3214, 16);
            int n3214 = BitConverter.ToInt32(raw3214, off1 + 12);
            byte[] f3214 = DecompressSlzChunk(raw3214, off1 + n3214, out nxt, out typ);
            int ng3214 = BitConverter.ToInt32(f3214, 0);
            int gBase3214 = (8 + ng3214 + 3) & ~3;
            var extras = new Dictionary<int, char> { { 0xFD, '「' }, { 0xF6, '」' }, { 0xEA, '•' } };
            foreach (var kv in extras)
            {
                byte w = f3214[8 + kv.Key - 1];
                byte[] bmp = new byte[24];
                Buffer.BlockCopy(f3214, gBase3214 + (kv.Key - 1) * 24, bmp, 0, 24);
                MasterFontByChar[kv.Value] = new MasterGlyph { Width = w, Bitmap24 = bmp };
                string key = BitConverter.ToString(bmp);
                if (!MasterCharByBitmap.ContainsKey(key)) MasterCharByBitmap[key] = kv.Value;
            }
            // Add File 3214 '?' bitmap as alternate recognition key for '?'
            {
                byte[] qbmp = new byte[24];
                Buffer.BlockCopy(f3214, gBase3214 + (0xED - 1) * 24, qbmp, 0, 24);
                string qk = BitConverter.ToString(qbmp);
                if (!MasterCharByBitmap.ContainsKey(qk)) MasterCharByBitmap[qk] = '?';
            }

            // Add all 28 PT-BR accented glyphs
            foreach (var g in PtBrGlyphs)
            {
                byte[] bmp = RenderGlyphBytes(g);
                MasterFontByChar[g.Ch] = new MasterGlyph { Width = g.Width, Bitmap24 = bmp };
                string key = BitConverter.ToString(bmp);
                if (!MasterCharByBitmap.ContainsKey(key)) MasterCharByBitmap[key] = g.Ch;
            }
        }

        // ============================================================
        // 5. Type A (Story Dialogues & Town Packs)
        // ============================================================
        const int TypeAPtBrStartSlot = 0x88;
        static readonly Dictionary<int, char> TypeAStandardDecode = new Dictionary<int, char>();
        static readonly Dictionary<char, int> TypeAStandardEncode = new Dictionary<char, int>();

        static void InitTypeATables()
        {
            if (TypeAStandardDecode.Count > 0) return;
            for (int i = 0; i < 10; i++) MapA(0xAA + i, (char)('0' + i));
            MapA(0xB4, '-');
            MapA(0xB5, '.');
            for (int i = 0; i < 26; i++) MapA(0xB6 + i, (char)('A' + i));
            for (int i = 0; i < 26; i++) MapA(0xD0 + i, (char)('a' + i));

            MapA(0xEA, '•');
            MapA(0xED, '?');
            MapA(0xEF, '!');
            MapA(0xF0, ')');
            MapA(0xF2, ']');
            MapA(0xF4, '>');
            MapA(0xF6, '」');
            MapA(0xF7, '(');
            MapA(0xF9, '[');
            MapA(0xFB, '<');
            MapA(0xFD, '「');
            MapA(0xFF, '=');
            MapA(0x100, ':');
            MapA(0x101, ';');
            MapA(0x103, ',');
            MapA(0x104, '/');
            MapA(0x105, ' ');
            MapA(0x106, '\'');

            for (int i = 0; i < PtBrGlyphs.Length; i++)
                MapA(TypeAPtBrStartSlot + i, PtBrGlyphs[i].Ch);
        }

        static void MapA(int g, char c)
        {
            TypeAStandardDecode[g] = c;
            if (!TypeAStandardEncode.ContainsKey(c)) TypeAStandardEncode[c] = g;
        }

        static byte[] PatchTypeAFontWithPtBr(byte[] origFont)
        {
            byte[] fnt = (byte[])origFont.Clone();
            int ng = BitConverter.ToInt32(fnt, 0);
            int h = BitConverter.ToInt32(fnt, 4);
            if (h != 12 || ng < TypeAPtBrStartSlot + PtBrGlyphs.Length)
                throw new Exception("Unexpected Type A font size: ng=" + ng + " h=" + h);
            int gBase = (8 + ng + 3) & ~3;
            for (int i = 0; i < PtBrGlyphs.Length; i++)
            {
                int slot = TypeAPtBrStartSlot + i;
                fnt[8 + slot - 1] = PtBrGlyphs[i].Width;
                byte[] gb = RenderGlyphBytes(PtBrGlyphs[i]);
                Buffer.BlockCopy(gb, 0, fnt, gBase + (slot - 1) * 24, 24);
            }
            return fnt;
        }

        static string DecodeTypeAString(byte[] data, int start, int end)
        {
            InitTypeATables();
            var sb = new StringBuilder();
            int p = start;
            while (p < end)
            {
                byte b0 = data[p];
                if (b0 == 0x00)
                {
                    if (p == end - 1) break;
                    sb.Append("<NUL>");
                    p++;
                    continue;
                }
                if (b0 == 0x01) { sb.Append("<SPEAKER>"); p++; continue; }
                if (b0 >= 0x80 && p + 1 < end)
                {
                    byte b1 = data[p + 1];
                    if (b1 == 0x80)
                    {
                        if (b0 == 0x80) { sb.Append("<NL>"); p += 2; continue; }
                        if (b0 == 0x82) { sb.Append("<END>"); p += 2; continue; }
                        if (b0 == 0x8C && p + 2 < end) { sb.AppendFormat("<CHAR:{0:X2}>", data[p + 2]); p += 3; continue; }
                        if (b0 == 0x8E && p + 2 < end) { sb.AppendFormat("<VAR:{0:X2}>", data[p + 2]); p += 3; continue; }
                        if (b0 == 0x86 && p + 2 < end) { sb.AppendFormat("<WAIT:{0:X2}>", data[p + 2]); p += 3; continue; }
                        if (b0 == 0x83 && p + 2 < end) { sb.AppendFormat("<CMD83:{0:X2}>", data[p + 2]); p += 3; continue; }
                        sb.AppendFormat("<C80:{0:X2}>", b0);
                        p += 2;
                        continue;
                    }
                    if (b1 >= 0x01 && b1 <= 0x1F)
                    {
                        int g = (b1 << 7) | (b0 & 0x7F);
                        char ch;
                        if (TypeAStandardDecode.TryGetValue(g, out ch))
                        {
                            if (ch == '<') sb.Append("<LT>");
                            else if (ch == '>') sb.Append("<GT>");
                            else sb.Append(ch);
                        }
                        else sb.AppendFormat("<G:{0:X3}>", g);
                        p += 2;
                        continue;
                    }
                }
                sb.AppendFormat("<B:{0:X2}>", b0);
                p++;
            }
            return sb.ToString();
        }

        static byte[] EncodeTypeAString(string text)
        {
            InitTypeATables();
            var ms = new MemoryStream();
            int i = 0;
            while (i < text.Length)
            {
                if (text[i] == '<')
                {
                    int close = text.IndexOf('>', i + 1);
                    if (close > i)
                    {
                        string tag = text.Substring(i + 1, close - i - 1);
                        if (tag == "SPEAKER") { ms.WriteByte(0x01); i = close + 1; continue; }
                        if (tag == "NUL") { ms.WriteByte(0x00); i = close + 1; continue; }
                        if (tag == "NL") { ms.WriteByte(0x80); ms.WriteByte(0x80); i = close + 1; continue; }
                        if (tag == "END") { ms.WriteByte(0x82); ms.WriteByte(0x80); i = close + 1; continue; }
                        if (tag == "LT") { WriteGlyphA(ms, TypeAStandardEncode['<']); i = close + 1; continue; }
                        if (tag == "GT") { WriteGlyphA(ms, TypeAStandardEncode['>']); i = close + 1; continue; }
                        if (tag.StartsWith("CHAR:")) { ms.WriteByte(0x8C); ms.WriteByte(0x80); ms.WriteByte(byte.Parse(tag.Substring(5), NumberStyles.HexNumber)); i = close + 1; continue; }
                        if (tag.StartsWith("VAR:")) { ms.WriteByte(0x8E); ms.WriteByte(0x80); ms.WriteByte(byte.Parse(tag.Substring(4), NumberStyles.HexNumber)); i = close + 1; continue; }
                        if (tag.StartsWith("WAIT:")) { ms.WriteByte(0x86); ms.WriteByte(0x80); ms.WriteByte(byte.Parse(tag.Substring(5), NumberStyles.HexNumber)); i = close + 1; continue; }
                        if (tag.StartsWith("CMD83:")) { ms.WriteByte(0x83); ms.WriteByte(0x80); ms.WriteByte(byte.Parse(tag.Substring(6), NumberStyles.HexNumber)); i = close + 1; continue; }
                        if (tag.StartsWith("C80:")) { ms.WriteByte(byte.Parse(tag.Substring(4), NumberStyles.HexNumber)); ms.WriteByte(0x80); i = close + 1; continue; }
                        if (tag.StartsWith("G:")) { WriteGlyphA(ms, int.Parse(tag.Substring(2), NumberStyles.HexNumber)); i = close + 1; continue; }
                        if (tag.StartsWith("B:")) { ms.WriteByte(byte.Parse(tag.Substring(2), NumberStyles.HexNumber)); i = close + 1; continue; }
                    }
                }
                char c = text[i++];
                if (c == '"') c = '\'';
                int g;
                if (!TypeAStandardEncode.TryGetValue(c, out g))
                    throw new Exception(string.Format("Unmapped char '{0}' (U+{1:X4}) in Type A string: {2}", c, (int)c, text));
                WriteGlyphA(ms, g);
            }
            ms.WriteByte(0x00);
            return ms.ToArray();
        }

        static void WriteGlyphA(MemoryStream ms, int g)
        {
            ms.WriteByte((byte)(0x80 | (g & 0x7F)));
            ms.WriteByte((byte)(g >> 7));
        }

        static int FindEndOfTypeAString(byte[] data, int start)
        {
            int p = start;
            while (p < data.Length)
            {
                if (data[p] == 0x00) return p + 1;
                if (data[p] >= 0x80 && p + 1 < data.Length)
                {
                    if (data[p + 1] == 0x80 && (data[p] == 0x8C || data[p] == 0x8E || data[p] == 0x86 || data[p] == 0x83))
                        p += 3;
                    else
                        p += 2;
                }
                else p++;
            }
            return data.Length;
        }

        static bool TryReadTypeA(FileStream fs, TocEntry e, out byte[] raw, out int off1, out int off2, out byte[] txt, out byte[] fnt, out int typ1, out int typ2)
        {
            raw = null; off1 = 0; off2 = 0; txt = null; fnt = null; typ1 = 0; typ2 = 0;
            if (e.Sectors <= 0 || e.Sectors > 600) return false;
            byte[] sec0 = ReadSectors(fs, e.Lba, 1);
            int cnt = BitConverter.ToInt32(sec0, 0);
            if (cnt < 2 || cnt > 16) return false;
            int o1 = BitConverter.ToInt32(sec0, 16);
            if (o1 <= 0 || o1 >= e.Sectors * 2048 - 16) return false;

            raw = ReadSectors(fs, e.Lba, e.Sectors);
            if (raw[o1] != 'S' || raw[o1 + 1] != 'L' || raw[o1 + 2] != 'Z') return false;
            int nxt1 = BitConverter.ToInt32(raw, o1 + 12);
            if (nxt1 <= 0 || o1 + nxt1 + 16 > raw.Length) return false;
            if (raw[o1 + nxt1] != 'S' || raw[o1 + nxt1 + 1] != 'L' || raw[o1 + nxt1 + 2] != 'Z') return false;

            int tmpNxt;
            txt = DecompressSlzChunk(raw, o1, out tmpNxt, out typ1);
            fnt = DecompressSlzChunk(raw, o1 + nxt1, out tmpNxt, out typ2);
            if (fnt == null || fnt.Length < 32 || BitConverter.ToInt32(fnt, 4) != 12) return false;

            off1 = o1;
            off2 = (cnt > 2) ? BitConverter.ToInt32(raw, 24) : raw.Length;
            return true;
        }

        static string[] DecodeAllTypeAStrings(byte[] txt)
        {
            int h0 = BitConverter.ToInt32(txt, 0);
            int sc = BitConverter.ToInt32(txt, 12);
            int ptrBase = h0 + 0x1C;
            int strBase = ptrBase + sc * 2;
            string[] res = new string[sc];
            for (int s = 0; s < sc; s++)
            {
                int start = strBase + BitConverter.ToUInt16(txt, ptrBase + s * 2);
                int end = (s + 1 < sc) ? (strBase + BitConverter.ToUInt16(txt, ptrBase + (s + 1) * 2)) : txt.Length;
                if (end < start || end > txt.Length) end = FindEndOfTypeAString(txt, start);
                res[s] = DecodeTypeAString(txt, start, end);
            }
            return res;
        }

        // ============================================================
        // 6. Type B (File 14 & File 1980)
        // ============================================================
        static byte[] PatchTypeBFontWithPtBr(byte[] origFont, out int ptBrStartSlot)
        {
            int oldNg = BitConverter.ToInt32(origFont, 0);
            int h = BitConverter.ToInt32(origFont, 4);
            if (h != 12 || oldNg < 96 || oldNg > 200)
                throw new Exception("Unexpected Type B font: ng=" + oldNg + " h=" + h);
            ptBrStartSlot = oldNg + 1;
            int newNg = ((oldNg + PtBrGlyphs.Length) + 3) & ~3;
            int oldGBase = (8 + oldNg + 3) & ~3;
            int newGBase = 8 + newNg;
            byte[] fnt = new byte[newGBase + newNg * 24];
            Buffer.BlockCopy(BitConverter.GetBytes(newNg), 0, fnt, 0, 4);
            Buffer.BlockCopy(BitConverter.GetBytes(h), 0, fnt, 4, 4);
            Buffer.BlockCopy(origFont, 8, fnt, 8, oldNg);
            Buffer.BlockCopy(origFont, oldGBase, fnt, newGBase, oldNg * 24);
            for (int i = 0; i < PtBrGlyphs.Length; i++)
            {
                int slot = ptBrStartSlot + i;
                fnt[8 + slot - 1] = PtBrGlyphs[i].Width;
                byte[] gb = RenderGlyphBytes(PtBrGlyphs[i]);
                Buffer.BlockCopy(gb, 0, fnt, newGBase + (slot - 1) * 24, 24);
            }
            return fnt;
        }

        static string DecodeTypeBString(byte[] data, int off, int ptBrStartSlot)
        {
            var sb = new StringBuilder();
            int p = off;
            while (p < data.Length && data[p] != 0)
            {
                byte b = data[p++];
                if (b >= 0x01 && b <= 0x5F)
                {
                    char c = (char)(b + 0x1F);
                    if (c == '<') sb.Append("<LT>");
                    else if (c == '>') sb.Append("<GT>");
                    else sb.Append(c);
                }
                else if (ptBrStartSlot > 0 && b >= ptBrStartSlot && b < ptBrStartSlot + PtBrGlyphs.Length)
                {
                    sb.Append(PtBrGlyphs[b - ptBrStartSlot].Ch);
                }
                else sb.AppendFormat("<B:{0:X2}>", b);
            }
            return sb.ToString();
        }

        static byte[] EncodeTypeBString(string text, int ptBrStartSlot)
        {
            var ptMap = new Dictionary<char, byte>();
            for (int k = 0; k < PtBrGlyphs.Length; k++)
                ptMap[PtBrGlyphs[k].Ch] = (byte)(ptBrStartSlot + k);

            var ms = new MemoryStream();
            int i = 0;
            while (i < text.Length)
            {
                if (text[i] == '<')
                {
                    int close = text.IndexOf('>', i + 1);
                    if (close > i)
                    {
                        string tag = text.Substring(i + 1, close - i - 1);
                        if (tag == "LT") { ms.WriteByte((byte)('<' - 0x1F)); i = close + 1; continue; }
                        if (tag == "GT") { ms.WriteByte((byte)('>' - 0x1F)); i = close + 1; continue; }
                        if (tag.StartsWith("B:")) { ms.WriteByte(byte.Parse(tag.Substring(2), NumberStyles.HexNumber)); i = close + 1; continue; }
                    }
                }
                char c = text[i++];
                byte pb;
                if (ptMap.TryGetValue(c, out pb)) ms.WriteByte(pb);
                else if (c >= 0x20 && c <= 0x7E) ms.WriteByte((byte)(c - 0x1F));
                else throw new Exception(string.Format("Unmapped char '{0}' (U+{1:X4}) in Type B string: {2}", c, (int)c, text));
            }
            ms.WriteByte(0x00);
            return ms.ToArray();
        }

        static void ExtractTypeB(FileStream fs, TocEntry[] toc, int fileId, string outPath)
        {
            var e = toc[fileId];
            byte[] raw = ReadSectors(fs, e.Lba, e.Sectors);
            int nxt, typ;
            byte[] txt = DecompressSlzChunk(raw, 0, out nxt, out typ);
            int n2, t2;
            byte[] fnt = DecompressSlzChunk(raw, nxt, out n2, out t2);
            int origNg = BitConverter.ToInt32(fnt, 0);

            var lines = new List<string>();
            lines.Add(string.Format("# SO2_TYPE_B FILE={0} ORIG_GLYPHS={1}", fileId, origNg));
            int p = 0, count = 0;
            while (p + 2 <= txt.Length)
            {
                ushort id = BitConverter.ToUInt16(txt, p);
                if (id == 0xFFFF) break;
                ushort off = BitConverter.ToUInt16(txt, p + 2);
                p += 4;
                lines.Add(string.Format("=== 0x{0:X4} ===", id));
                lines.Add(DecodeTypeBString(txt, off, 0));
                count++;
            }
            Directory.CreateDirectory(Path.GetDirectoryName(outPath));
            File.WriteAllLines(outPath, lines.ToArray(), new UTF8Encoding(false));
            Console.WriteLine(string.Format("  [Type B] File {0,4}: {1,4} entries -> {2}", fileId, count, outPath));
        }

        static bool InsertTypeB(FileStream fs, TocEntry[] toc, int fileId, string inPath, bool patchFont, ref int nextFreeLba)
        {
            var entries = new List<KeyValuePair<ushort, string>>();
            string[] lines = File.ReadAllLines(inPath, Encoding.UTF8);
            for (int i = 0; i < lines.Length; i++)
            {
                string ln = lines[i];
                if (ln.StartsWith("=== 0x") && ln.EndsWith(" ==="))
                {
                    ushort id = ushort.Parse(ln.Substring(6, 4), NumberStyles.HexNumber);
                    string val = (i + 1 < lines.Length) ? lines[++i] : "";
                    entries.Add(new KeyValuePair<ushort, string>(id, val));
                }
            }

            var e = toc[fileId];
            byte[] raw = ReadSectors(fs, e.Lba, e.Sectors);
            var chunks = new List<byte[]>();
            var types = new List<int>();
            int off = 0;
            while (off < raw.Length && raw[off] == 'S' && raw[off + 1] == 'L' && raw[off + 2] == 'Z')
            {
                int nxt, typ;
                chunks.Add(DecompressSlzChunk(raw, off, out nxt, out typ));
                types.Add(typ);
                if (nxt <= 0) break;
                off += nxt;
            }

            int ptStart = BitConverter.ToInt32(chunks[1], 0) + 1;
            if (patchFont && chunks.Count > 1)
                chunks[1] = PatchTypeBFontWithPtBr(chunks[1], out ptStart);

            int tableSize = entries.Count * 4 + 2;
            var strPool = new MemoryStream();
            var ptrs = new List<ushort>();
            foreach (var kv in entries)
            {
                ptrs.Add((ushort)(tableSize + strPool.Length));
                byte[] enc = EncodeTypeBString(kv.Value, ptStart);
                strPool.Write(enc, 0, enc.Length);
            }
            byte[] newTxt = new byte[tableSize + strPool.Length];
            for (int i = 0; i < entries.Count; i++)
            {
                Buffer.BlockCopy(BitConverter.GetBytes(entries[i].Key), 0, newTxt, i * 4, 2);
                Buffer.BlockCopy(BitConverter.GetBytes(ptrs[i]), 0, newTxt, i * 4 + 2, 2);
            }
            newTxt[entries.Count * 4] = 0xFF;
            newTxt[entries.Count * 4 + 1] = 0xFF;
            Buffer.BlockCopy(strPool.ToArray(), 0, newTxt, tableSize, (int)strPool.Length);
            chunks[0] = newTxt;

            var rebuilt = new MemoryStream();
            for (int c = 0; c < chunks.Count; c++)
            {
                byte[] comp = CompressSlz(chunks[c], types[c], c + 1 < chunks.Count);
                rebuilt.Write(comp, 0, comp.Length);
            }
            byte[] finalData = rebuilt.ToArray();
            bool reloc = WriteFileWithRelocation(fs, toc, fileId, finalData, ref nextFreeLba);
            Console.WriteLine(string.Format("  [Insert B] File {0,4}: {1}B ({2})", fileId, finalData.Length, reloc ? "RELOCATED LBA=" + toc[fileId].Lba : "in-place"));
            return reloc;
        }

        // ============================================================
        // 7. Type C (Menus / Shops / Specialties / Item Names: 2983..3025)
        // ============================================================
        static readonly int[] TypeCFileIds = new int[] { 2983, 2987, 2991, 2995, 2999, 3000, 3005, 3007, 3009, 3011, 3013, 3015, 3017, 3019, 3025 };

        static void ExtractTypeC(FileStream fs, TocEntry[] toc, int fileId, string outPath)
        {
            LoadMasterFont(fs, toc);
            var e = toc[fileId];
            byte[] raw = ReadSectors(fs, e.Lba, e.Sectors);
            int nxt, typ;
            byte[] dec = DecompressSlzChunk(raw, 0, out nxt, out typ);

            int h0 = BitConverter.ToInt32(dec, 0);
            int h1 = BitConverter.ToInt32(dec, 4); // font offset
            int ng = BitConverter.ToInt32(dec, h1);
            int gBase = (h1 + 8 + ng + 3) & ~3;

            char[] tbl = new char[ng + 1];
            for (int g = 0; g < ng; g++)
            {
                string k = BitConverter.ToString(dec, gBase + g * 24, 24);
                char c;
                tbl[g + 1] = MasterCharByBitmap.TryGetValue(k, out c) ? c : '\0';
            }

            int firstPtr = BitConverter.ToInt32(dec, h0);
            int ptrCnt = firstPtr / 4;
            int[] blockPtrs = new int[ptrCnt];
            for (int b = 0; b < ptrCnt; b++)
                blockPtrs[b] = BitConverter.ToInt32(dec, h0 + b * 4);

            // Map offset -> list of block indices starting at that exact offset
            var offsetToBlocks = new Dictionary<int, List<int>>();
            for (int b = 0; b < ptrCnt; b++)
            {
                int abs = h0 + blockPtrs[b];
                if (!offsetToBlocks.ContainsKey(abs)) offsetToBlocks[abs] = new List<int>();
                offsetToBlocks[abs].Add(b);
            }

            var lines = new List<string>();
            lines.Add(string.Format("# SO2_TYPE_C FILE={0} BLOCKS={1} ORIG_GLYPHS={2}", fileId, ptrCnt, ng));

            int p = h0 + firstPtr;
            int strIdx = 0;
            // Trim trailing zero padding right before font (4-byte alignment)
            int textEnd = h1;
            int lastBlockPtr = 0;
            for (int b = 0; b < ptrCnt; b++) if (h0 + blockPtrs[b] > lastBlockPtr) lastBlockPtr = h0 + blockPtrs[b];
            // Keep all strings up to h1; preserve trailing padding count via alignment on rebuild
            while (p < textEnd)
            {
                string blockTag = "";
                List<int> blks;
                if (offsetToBlocks.TryGetValue(p, out blks))
                    blockTag = " BLOCKS=" + string.Join(",", blks);

                // Check if remaining bytes are purely 0x00 padding (and no block points here or later)
                bool allZero = true;
                bool anyBlockLater = false;
                for (int q = p; q < textEnd; q++)
                {
                    if (dec[q] != 0) { allZero = false; break; }
                    if (offsetToBlocks.ContainsKey(q)) anyBlockLater = true;
                }
                if (allZero && !anyBlockLater) break;

                var sb = new StringBuilder();
                while (p < textEnd && dec[p] != 0)
                {
                    byte b0 = dec[p];
                    if (b0 >= 0x80 && p + 1 < textEnd)
                    {
                        byte b1 = dec[p + 1];
                        if (b1 == 0x80)
                        {
                            if (b0 == 0x80) { sb.Append("<NL>"); p += 2; continue; }
                            if ((b0 == 0x86 || b0 == 0x8C) && p + 2 < textEnd)
                            {
                                sb.AppendFormat("<M{0:X2}:{1:X2}>", b0, dec[p + 2]);
                                p += 3;
                                continue;
                            }
                            sb.AppendFormat("<C80:{0:X2}>", b0);
                            p += 2;
                            continue;
                        }
                        if (b1 >= 0x01 && b1 <= 0x1F)
                        {
                            int g = (b1 << 7) | (b0 & 0x7F);
                            if (g < tbl.Length && tbl[g] != '\0')
                            {
                                char ch = tbl[g];
                                if (ch == '<') sb.Append("<LT>");
                                else if (ch == '>') sb.Append("<GT>");
                                else sb.Append(ch);
                            }
                            else sb.AppendFormat("<G:{0:X3}>", g);
                            p += 2;
                            continue;
                        }
                    }
                    if (b0 < tbl.Length && tbl[b0] != '\0')
                    {
                        char ch = tbl[b0];
                        if (ch == '<') sb.Append("<LT>");
                        else if (ch == '>') sb.Append("<GT>");
                        else sb.Append(ch);
                    }
                    else sb.AppendFormat("<G:{0:X3}>", b0);
                    p++;
                }
                if (p < textEnd && dec[p] == 0) p++;
                lines.Add(string.Format("=== #{0:D4}{1} ===", strIdx++, blockTag));
                lines.Add(sb.ToString());
            }

            Directory.CreateDirectory(Path.GetDirectoryName(outPath));
            File.WriteAllLines(outPath, lines.ToArray(), new UTF8Encoding(false));
            Console.WriteLine(string.Format("  [Type C] File {0,4}: {1,4} strings ({2} blocks, {3} glyphs) -> {4}", fileId, strIdx, ptrCnt, ng, outPath));
        }

        static void WriteGlyphC(MemoryStream ms, int g)
        {
            if (g < 0x80)
            {
                ms.WriteByte((byte)g);
            }
            else
            {
                ms.WriteByte((byte)(0x80 | (g & 0x7F)));
                ms.WriteByte((byte)(g >> 7));
            }
        }

        static bool InsertTypeC(FileStream fs, TocEntry[] toc, int fileId, string inPath, ref int nextFreeLba)
        {
            LoadMasterFont(fs, toc);
            var e = toc[fileId];
            byte[] raw = ReadSectors(fs, e.Lba, e.Sectors);
            int nxt, typ;
            byte[] orig = DecompressSlzChunk(raw, 0, out nxt, out typ);

            int h0 = BitConverter.ToInt32(orig, 0);
            int secCount = h0 / 4;
            int[] secOffs = new int[secCount];
            for (int k = 0; k < secCount; k++) secOffs[k] = BitConverter.ToInt32(orig, k * 4);

            int oldFontOff = secOffs[1];
            int oldNg = BitConverter.ToInt32(orig, oldFontOff);
            int oldGBase = (oldFontOff + 8 + oldNg + 3) & ~3;
            int oldFontEnd = oldGBase + oldNg * 24;

            // Build char->slot map from original font (keep ALL 1..oldNg slots intact!)
            var charToSlot = new Dictionary<char, int>();
            var widths = new List<byte>();
            var bitmaps = new List<byte[]>();
            for (int g = 0; g < oldNg; g++)
            {
                byte gw = orig[oldFontOff + 8 + g];
                widths.Add(gw);
                byte[] bmp = new byte[24];
                Buffer.BlockCopy(orig, oldGBase + g * 24, bmp, 0, 24);
                bitmaps.Add(bmp);
                string key = BitConverter.ToString(bmp);
                char ch;
                if (MasterCharByBitmap.TryGetValue(key, out ch))
                {
                    // Avoid mapping ASCII space ' ' (4px) to full-width Japanese space (8px) or zero-width padding glyph
                    if (ch == ' ' && gw != MasterFontByChar[' '].Width) continue;
                    if (!charToSlot.ContainsKey(ch))
                        charToSlot[ch] = g + 1;
                }
            }

            // Parse translated file
            int ptrCnt = BitConverter.ToInt32(orig, h0) / 4;
            int[] newBlockPtrs = new int[ptrCnt];
            for (int b = 0; b < ptrCnt; b++) newBlockPtrs[b] = -1;

            string[] lines = File.ReadAllLines(inPath, Encoding.UTF8);
            var strPool = new MemoryStream();
            int firstPtr = ptrCnt * 4;

            for (int i = 0; i < lines.Length; i++)
            {
                string ln = lines[i];
                if (!ln.StartsWith("=== #") || !ln.EndsWith(" ===")) continue;
                int blkIdx = ln.IndexOf("BLOCKS=");
                if (blkIdx >= 0)
                {
                    string blist = ln.Substring(blkIdx + 7, ln.Length - 4 - (blkIdx + 7)).Trim();
                    foreach (var bs in blist.Split(','))
                        newBlockPtrs[int.Parse(bs)] = firstPtr + (int)strPool.Length;
                }
                string val = (i + 1 < lines.Length) ? lines[++i] : "";
                // Encode 1-byte (<0x80) or 2-byte (>=0x80) string, dynamically appending new PT-BR glyphs if needed
                int pos = 0;
                while (pos < val.Length)
                {
                    if (val[pos] == '<')
                    {
                        int close = val.IndexOf('>', pos + 1);
                        if (close > pos)
                        {
                            string tag = val.Substring(pos + 1, close - pos - 1);
                            if (tag == "NL") { strPool.WriteByte(0x80); strPool.WriteByte(0x80); pos = close + 1; continue; }
                            if (tag == "LT") { WriteGlyphC(strPool, GetOrAddTypeCGlyph('<', charToSlot, widths, bitmaps)); pos = close + 1; continue; }
                            if (tag == "GT") { WriteGlyphC(strPool, GetOrAddTypeCGlyph('>', charToSlot, widths, bitmaps)); pos = close + 1; continue; }
                            if (tag.StartsWith("M86:")) { strPool.WriteByte(0x86); strPool.WriteByte(0x80); strPool.WriteByte(byte.Parse(tag.Substring(4), NumberStyles.HexNumber)); pos = close + 1; continue; }
                            if (tag.StartsWith("M8C:")) { strPool.WriteByte(0x8C); strPool.WriteByte(0x80); strPool.WriteByte(byte.Parse(tag.Substring(4), NumberStyles.HexNumber)); pos = close + 1; continue; }
                            if (tag.StartsWith("C80:")) { strPool.WriteByte(byte.Parse(tag.Substring(4), NumberStyles.HexNumber)); strPool.WriteByte(0x80); pos = close + 1; continue; }
                            if (tag.StartsWith("G:")) { WriteGlyphC(strPool, int.Parse(tag.Substring(2), NumberStyles.HexNumber)); pos = close + 1; continue; }
                        }
                    }
                    char ch = val[pos++];
                    WriteGlyphC(strPool, GetOrAddTypeCGlyph(ch, charToSlot, widths, bitmaps));
                }
                strPool.WriteByte(0x00);
            }

            // Any unassigned block ptr points to end of pool (empty block)
            for (int b = 0; b < ptrCnt; b++)
                if (newBlockPtrs[b] < 0) newBlockPtrs[b] = firstPtr + (int)strPool.Length;

            // Pad text section to 4-byte alignment before font
            while (((h0 + firstPtr + strPool.Length) & 3) != 0) strPool.WriteByte(0x00);
            int newFontOff = h0 + firstPtr + (int)strPool.Length;

            // Build new font: PS1 engine computes bitmaps = fontBase + 8 + ng (NO rounding!) and uses lhu,
            // so ng MUST be a multiple of 4 (pad with zero dummy glyphs just like tri-Ace's font compiler!).
            while ((widths.Count & 3) != 0)
            {
                widths.Add(0);
                bitmaps.Add(new byte[24]);
            }
            int newNg = widths.Count;
            int newFntGBase = 8 + newNg;
            byte[] newFnt = new byte[newFntGBase + newNg * 24];
            Buffer.BlockCopy(BitConverter.GetBytes(newNg), 0, newFnt, 0, 4);
            Buffer.BlockCopy(BitConverter.GetBytes(12), 0, newFnt, 4, 4);
            for (int g = 0; g < newNg; g++)
            {
                newFnt[8 + g] = widths[g];
                Buffer.BlockCopy(bitmaps[g], 0, newFnt, newFntGBase + g * 24, 24);
            }
            int newFontEnd = newFontOff + newFnt.Length;
            int tailLen = orig.Length - oldFontEnd;
            int fontEndDelta = newFontEnd - oldFontEnd;

            byte[] rebuilt = new byte[newFontEnd + tailLen];
            // Section header
            Buffer.BlockCopy(BitConverter.GetBytes(h0), 0, rebuilt, 0, 4);
            Buffer.BlockCopy(BitConverter.GetBytes(newFontOff), 0, rebuilt, 4, 4);
            for (int k = 2; k < secCount; k++)
                Buffer.BlockCopy(BitConverter.GetBytes(secOffs[k] + fontEndDelta), 0, rebuilt, k * 4, 4);
            // Block pointers
            for (int b = 0; b < ptrCnt; b++)
                Buffer.BlockCopy(BitConverter.GetBytes(newBlockPtrs[b]), 0, rebuilt, h0 + b * 4, 4);
            // String pool
            byte[] poolBytes = strPool.ToArray();
            Buffer.BlockCopy(poolBytes, 0, rebuilt, h0 + firstPtr, poolBytes.Length);
            // Font
            Buffer.BlockCopy(newFnt, 0, rebuilt, newFontOff, newFnt.Length);
            // Post-font tail (unchanged binary sections)
            if (tailLen > 0)
                Buffer.BlockCopy(orig, oldFontEnd, rebuilt, newFontEnd, tailLen);

            byte[] comp = CompressSlz(rebuilt, typ, false);
            bool reloc = WriteFileWithRelocation(fs, toc, fileId, comp, ref nextFreeLba);
            Console.WriteLine(string.Format("  [Insert C] File {0,4}: dec {1}->{2}B, glyphs {3}->{4}, comp {5}B ({6})",
                fileId, orig.Length, rebuilt.Length, oldNg, newNg, comp.Length, reloc ? "RELOCATED LBA=" + toc[fileId].Lba : "in-place"));
            return reloc;
        }

        static int GetOrAddTypeCGlyph(char ch, Dictionary<char, int> charToSlot, List<byte> widths, List<byte[]> bitmaps)
        {
            int slot;
            if (charToSlot.TryGetValue(ch, out slot)) return slot;
            MasterGlyph mg;
            if (!MasterFontByChar.TryGetValue(ch, out mg))
                throw new Exception(string.Format("Unmapped char '{0}' (U+{1:X4}) in Type C font!", ch, (int)ch));
            int newSlot = widths.Count + 1;
            widths.Add(mg.Width);
            bitmaps.Add(mg.Bitmap24);
            charToSlot[ch] = newSlot;
            return newSlot;
        }

        // ============================================================
        // 8. Type D (Spell & Item Descriptions: File 2271 & File 2272)
        // ============================================================
        static void ExtractTypeD(FileStream fs, TocEntry[] toc, int fileId, string outPath)
        {
            LoadMasterFont(fs, toc);
            var e = toc[fileId];
            byte[] raw = ReadSectors(fs, e.Lba, e.Sectors);
            var lines = new List<string>();
            lines.Add(string.Format("# SO2_TYPE_D FILE={0} SECTORS={1}", fileId, e.Sectors));
            int valid = 0;
            for (int s = 0; s < e.Sectors; s++)
            {
                int baseOff = s * 2048;
                int ng = BitConverter.ToInt32(raw, baseOff + 0x80);
                int fh = BitConverter.ToInt32(raw, baseOff + 0x84);
                if (fh != 12 || ng <= 0 || ng > 128) continue;
                int gBase = baseOff + ((0x88 + ng + 3) & ~3);
                string[] tbl = new string[ng + 1];
                for (int g = 0; g < ng; g++)
                {
                    string k = BitConverter.ToString(raw, gBase + g * 24, 24);
                    char c;
                    if (MasterCharByBitmap.TryGetValue(k, out c))
                    {
                        if (c == '<') tbl[g + 1] = "<LT>";
                        else if (c == '>') tbl[g + 1] = "<GT>";
                        else tbl[g + 1] = c.ToString();
                    }
                    else
                    {
                        // Preserve exact width + 24-byte bitmap hex for rare icon (e.g. ♪)
                        tbl[g + 1] = string.Format("<GLYPH:{0:X2}:{1}>", raw[baseOff + 0x88 + g], k.Replace("-", ""));
                    }
                }
                var sb = new StringBuilder();
                for (int p = 0; p < 128 && raw[baseOff + p] != 0; p++)
                {
                    byte b = raw[baseOff + p];
                    sb.Append(b < tbl.Length ? tbl[b] : string.Format("<B:{0:X2}>", b));
                }
                lines.Add(string.Format("=== S{0:D4} ===", s));
                lines.Add(sb.ToString());
                valid++;
            }
            Directory.CreateDirectory(Path.GetDirectoryName(outPath));
            File.WriteAllLines(outPath, lines.ToArray(), new UTF8Encoding(false));
            Console.WriteLine(string.Format("  [Type D] File {0,4}: {1,4}/{2} descriptions -> {3}", fileId, valid, e.Sectors, outPath));
        }

        static void InsertTypeD(FileStream fs, TocEntry[] toc, int fileId, string inPath)
        {
            LoadMasterFont(fs, toc);
            var e = toc[fileId];
            string[] lines = File.ReadAllLines(inPath, Encoding.UTF8);
            int patched = 0;
            for (int i = 0; i < lines.Length; i++)
            {
                string ln = lines[i];
                if (!ln.StartsWith("=== S") || !ln.EndsWith(" ===")) continue;
                int secIdx = int.Parse(ln.Substring(5, 4));
                string val = (i + 1 < lines.Length) ? lines[++i] : "";

                // Deduplicate unique glyphs inside this sector so up to 127 chars fit easily inside 2048 bytes!
                var indices = new List<byte>();
                var widths = new List<byte>();
                var bitmaps = new List<byte[]>();
                var keyToSlot = new Dictionary<string, byte>();

                int pos = 0;
                while (pos < val.Length)
                {
                    byte w; byte[] bmp;
                    if (val[pos] == '<')
                    {
                        int close = val.IndexOf('>', pos + 1);
                        if (close > pos)
                        {
                            string tag = val.Substring(pos + 1, close - pos - 1);
                            if (tag == "LT") { var mg = MasterFontByChar['<']; w = mg.Width; bmp = mg.Bitmap24; pos = close + 1; }
                            else if (tag == "GT") { var mg = MasterFontByChar['>']; w = mg.Width; bmp = mg.Bitmap24; pos = close + 1; }
                            else if (tag.StartsWith("GLYPH:"))
                            {
                                string[] parts = tag.Split(':');
                                w = byte.Parse(parts[1], NumberStyles.HexNumber);
                                bmp = new byte[24];
                                for (int k = 0; k < 24; k++) bmp[k] = byte.Parse(parts[2].Substring(k * 2, 2), NumberStyles.HexNumber);
                                pos = close + 1;
                            }
                            else { char c0 = val[pos++]; var mg = MasterFontByChar[c0]; w = mg.Width; bmp = mg.Bitmap24; }
                        }
                        else { char c0 = val[pos++]; var mg = MasterFontByChar[c0]; w = mg.Width; bmp = mg.Bitmap24; }
                    }
                    else
                    {
                        char c0 = val[pos++];
                        MasterGlyph mg;
                        if (!MasterFontByChar.TryGetValue(c0, out mg))
                            throw new Exception(string.Format("Unmapped char '{0}' in Type D File {1} sec {2}", c0, fileId, secIdx));
                        w = mg.Width; bmp = mg.Bitmap24;
                    }
                    string gk = w.ToString("X2") + ":" + BitConverter.ToString(bmp);
                    byte slot;
                    if (!keyToSlot.TryGetValue(gk, out slot))
                    {
                        slot = (byte)(widths.Count + 1);
                        widths.Add(w);
                        bitmaps.Add(bmp);
                        keyToSlot[gk] = slot;
                    }
                    indices.Add(slot);
                }

                if (indices.Count > 127)
                    throw new Exception(string.Format("Type D File {0} sec {1} string too long ({2} > 127 chars)", fileId, secIdx, indices.Count));
                // PS1 engine computes bitmaps = fontBase + 8 + ng without rounding -> pad ng to multiple of 4!
                while ((widths.Count & 3) != 0)
                {
                    widths.Add(0);
                    bitmaps.Add(new byte[24]);
                }
                int ng = widths.Count;
                int gBase = 0x88 + ng;
                if (gBase + ng * 24 > 2048)
                    throw new Exception(string.Format("Type D File {0} sec {1} font overflowed 2048B ({2} unique glyphs)", fileId, secIdx, ng));

                byte[] secBuf = new byte[2048];
                for (int k = 0; k < indices.Count; k++) secBuf[k] = indices[k];
                Buffer.BlockCopy(BitConverter.GetBytes(ng), 0, secBuf, 0x80, 4);
                Buffer.BlockCopy(BitConverter.GetBytes(12), 0, secBuf, 0x84, 4);
                for (int g = 0; g < ng; g++)
                {
                    secBuf[0x88 + g] = widths[g];
                    Buffer.BlockCopy(bitmaps[g], 0, secBuf, gBase + g * 24, 24);
                }
                WriteMode2Form1Sector(fs, e.Lba + secIdx, secBuf, 0);
                patched++;
            }
            Console.WriteLine(string.Format("  [Insert D] File {0,4}: {1} description sectors patched in-place", fileId, patched));
        }

        // ============================================================
        // 9. Batch Extract-All (Entire Disc 1!) + Common Deduplication
        // ============================================================
        static List<int> GetAllTypeACandidateIds()
        {
            var ids = new List<int>();
            for (int id = 3207; id <= 4034; id++) ids.Add(id);
            for (int id = 4116; id <= 4187; id++) ids.Add(id);
            for (int id = 4255; id <= 4317; id++) ids.Add(id);
            ids.Add(4320); ids.Add(4321);
            return ids;
        }

        static void ExtractAll(string isoPath, string outDir)
        {
            Console.WriteLine("=== Extracting ALL Disc 1 Texts ===");
            using (var fs = File.OpenRead(isoPath))
            {
                int nextFree;
                var toc = ReadToc(fs, out nextFree);
                LoadMasterFont(fs, toc);

                // 1) Type B: File 14 (New Game) & File 1980 (Battle/System)
                ExtractTypeB(fs, toc, 14, Path.Combine(outDir, @"sistema\file_0014_newgame.txt"));
                ExtractTypeB(fs, toc, 1980, Path.Combine(outDir, @"sistema\file_1980_batalha.txt"));

                // 2) Type C: 15 Menu/Shop/Specialty/Item-Name files
                foreach (int cid in TypeCFileIds)
                    ExtractTypeC(fs, toc, cid, Path.Combine(outDir, string.Format(@"menus\file_{0:D4}.txt", cid)));

                // 3) Type D: Spell & Item descriptions
                ExtractTypeD(fs, toc, 2271, Path.Combine(outDir, @"descricoes\file_2271_magias.txt"));
                ExtractTypeD(fs, toc, 2272, Path.Combine(outDir, @"descricoes\file_2272_itens.txt"));

                // 4) Type A: Pass 1 - decode all rooms & count frequency of each exact string to detect shared template
                var candidateIds = GetAllTypeACandidateIds();
                var roomStrings = new Dictionary<int, string[]>();
                var freq = new Dictionary<string, int>();

                foreach (int id in candidateIds)
                {
                    if (toc[id].Sectors <= 0) continue;
                    byte[] raw, txt, fnt; int off1, off2, typ1, typ2;
                    if (!TryReadTypeA(fs, toc[id], out raw, out off1, out off2, out txt, out fnt, out typ1, out typ2)) continue;
                    string[] arr = DecodeAllTypeAStrings(txt);
                    roomStrings[id] = arr;
                    var seenInRoom = new HashSet<string>();
                    foreach (var s in arr)
                        if (seenInRoom.Add(s))
                            freq[s] = freq.ContainsKey(s) ? freq[s] + 1 : 1;
                }

                // Strings appearing identically in >= 50 rooms belong to the shared system/pickpocket template
                var commonList = new List<string>();
                var commonSet = new HashSet<string>();
                foreach (var kv in freq)
                {
                    if (kv.Value >= 50 && kv.Key.Length > 0 && kv.Key != "<B:28>")
                    {
                        commonList.Add(kv.Key);
                        commonSet.Add(kv.Key);
                    }
                }
                commonList.Sort((a, b) => freq[b].CompareTo(freq[a]));

                // Write common_type_a.txt (ORIG -> TRANS format!)
                string commonPath = Path.Combine(outDir, @"sistema\common_type_a.txt");
                var commonLines = new List<string>();
                commonLines.Add("# SO2_COMMON_TYPE_A COUNT=" + commonList.Count);
                commonLines.Add("# Cada entrada abaixo aparece em >= 50 arquivos de dialogo. Traduza apenas a linha TRANS.");
                for (int k = 0; k < commonList.Count; k++)
                {
                    commonLines.Add(string.Format("=== C{0:D3} (usado em {1} salas) ===", k, freq[commonList[k]]));
                    commonLines.Add("ORIG=" + commonList[k]);
                    commonLines.Add("TRANS=" + commonList[k]);
                }
                File.WriteAllLines(commonPath, commonLines.ToArray(), new UTF8Encoding(false));
                Console.WriteLine(string.Format("  [Common A] {0} shared strings -> {1}", commonList.Count, commonPath));

                // Pass 2 - write individual room files ONLY for rooms with unique dialogue strings!
                string diagDir = Path.Combine(outDir, "dialogos");
                Directory.CreateDirectory(diagDir);
                var manifest = new List<string>();
                manifest.Add("FileID\tTotalStrings\tUniqueStrings\tPreview");

                int roomsWithUnique = 0, totalUniqueStrings = 0, totalAllStrings = 0;
                foreach (var kv in roomStrings)
                {
                    int id = kv.Key;
                    string[] arr = kv.Value;
                    totalAllStrings += arr.Length;
                    var uniqLines = new List<string>();
                    uniqLines.Add(string.Format("# SO2_TYPE_A_PARTIAL FILE={0} TOTAL_STRINGS={1}", id, arr.Length));
                    int uCount = 0;
                    string preview = "";
                    for (int s = 0; s < arr.Length; s++)
                    {
                        if (commonSet.Contains(arr[s]) || arr[s] == "<B:28>" || arr[s].Length == 0) continue;
                        uniqLines.Add(string.Format("=== #{0:D3} ===", s));
                        uniqLines.Add(arr[s]);
                        uCount++;
                        if (preview == "" && arr[s].Length > 6)
                            preview = arr[s].Length > 90 ? arr[s].Substring(0, 90) + "..." : arr[s];
                    }
                    if (uCount > 0)
                    {
                        roomsWithUnique++;
                        totalUniqueStrings += uCount;
                        string rPath = Path.Combine(diagDir, string.Format("F{0:D4}.txt", id));
                        File.WriteAllLines(rPath, uniqLines.ToArray(), new UTF8Encoding(false));
                        manifest.Add(string.Format("{0}\t{1}\t{2}\t{3}", id, arr.Length, uCount, preview.Replace("\t", " ")));
                    }
                }
                File.WriteAllLines(Path.Combine(outDir, "manifest_dialogos.tsv"), manifest.ToArray(), new UTF8Encoding(false));
                Console.WriteLine(string.Format("  [Type A] {0} rooms scanned -> {1} rooms with unique dialogues ({2} unique strings / {3} total before dedup)",
                    roomStrings.Count, roomsWithUnique, totalUniqueStrings, totalAllStrings));
            }
        }

        // ============================================================
        // 10. Batch Build-ISO (Applies ALL translated files in folder!)
        // ============================================================
        static Dictionary<string, string> LoadCommonOverrides(string transDir)
        {
            var map = new Dictionary<string, string>();
            string p = Path.Combine(transDir, @"sistema\common_type_a.txt");
            if (!File.Exists(p)) return map;
            string[] lines = File.ReadAllLines(p, Encoding.UTF8);
            string curOrig = null;
            foreach (var ln in lines)
            {
                if (ln.StartsWith("ORIG=")) curOrig = ln.Substring(5);
                else if (ln.StartsWith("TRANS=") && curOrig != null)
                {
                    string tr = ln.Substring(6);
                    if (tr != curOrig) map[curOrig] = tr;
                    curOrig = null;
                }
            }
            return map;
        }

        static Dictionary<int, string> LoadPartialOrFullTypeA(string path)
        {
            var map = new Dictionary<int, string>();
            string[] lines = File.ReadAllLines(path, Encoding.UTF8);
            for (int i = 0; i < lines.Length; i++)
            {
                string ln = lines[i];
                if (ln.StartsWith("=== #") && ln.EndsWith(" ==="))
                {
                    int idx = int.Parse(ln.Substring(5, ln.Length - 9));
                    string val = (i + 1 < lines.Length) ? lines[++i] : "";
                    map[idx] = val;
                }
            }
            return map;
        }

        static bool PatchTypeARoom(FileStream fs, TocEntry[] toc, int fileId, Dictionary<int, string> idxOverrides, Dictionary<string, string> commonOverrides, ref int nextFreeLba)
        {
            byte[] raw, origTxt, origFnt; int off1, off2, typ1, typ2;
            if (!TryReadTypeA(fs, toc[fileId], out raw, out off1, out off2, out origTxt, out origFnt, out typ1, out typ2))
                return false;

            string[] decoded = DecodeAllTypeAStrings(origTxt);
            bool changed = false;
            for (int s = 0; s < decoded.Length; s++)
            {
                string ov;
                if (idxOverrides != null && idxOverrides.TryGetValue(s, out ov))
                {
                    if (ov != decoded[s]) { decoded[s] = ov; changed = true; }
                }
                else if (commonOverrides != null && commonOverrides.TryGetValue(decoded[s], out ov))
                {
                    decoded[s] = ov; changed = true;
                }
            }
            if (!changed) return false;

            int cnt = BitConverter.ToInt32(raw, 0);
            int[] entryOffs = new int[cnt];
            for (int k = 0; k < cnt; k++) entryOffs[k] = BitConverter.ToInt32(raw, 8 + k * 8);

            int h0 = BitConverter.ToInt32(origTxt, 0);
            int sc = BitConverter.ToInt32(origTxt, 12);
            int ptrBase = h0 + 0x1C;
            int strBase = ptrBase + sc * 2;

            var pool = new MemoryStream();
            ushort[] ptrs = new ushort[sc];
            for (int s = 0; s < sc; s++)
            {
                if (pool.Length > 0xFFFF)
                    throw new Exception("File " + fileId + " string pool exceeded 64KB!");
                ptrs[s] = (ushort)pool.Length;
                byte[] enc = EncodeTypeAString(decoded[s]);
                pool.Write(enc, 0, enc.Length);
            }
            byte[] poolBytes = pool.ToArray();
            byte[] newTxt = new byte[strBase + poolBytes.Length];
            Buffer.BlockCopy(origTxt, 0, newTxt, 0, ptrBase);
            Buffer.BlockCopy(BitConverter.GetBytes(poolBytes.Length), 0, newTxt, 16, 4);
            for (int s = 0; s < sc; s++) Buffer.BlockCopy(BitConverter.GetBytes(ptrs[s]), 0, newTxt, ptrBase + s * 2, 2);
            Buffer.BlockCopy(poolBytes, 0, newTxt, strBase, poolBytes.Length);

            byte[] newFnt = PatchTypeAFontWithPtBr(origFnt);
            byte[] compTxt = CompressSlz(newTxt, typ1, true);
            byte[] compFnt = CompressSlz(newFnt, typ2, false);
            byte[] newEntry1 = new byte[compTxt.Length + compFnt.Length];
            Buffer.BlockCopy(compTxt, 0, newEntry1, 0, compTxt.Length);
            Buffer.BlockCopy(compFnt, 0, newEntry1, compTxt.Length, compFnt.Length);

            int oldEntry1Len = off2 - off1;
            int delta = newEntry1.Length - oldEntry1Len;
            int tailStart = off2;
            int tailEnd = raw.Length;
            while (tailEnd > tailStart && raw[tailEnd - 1] == 0) tailEnd--;
            int tailLen = tailEnd - tailStart;

            int totalNeeded = off1 + newEntry1.Length + tailLen;
            int outLen = Math.Max(toc[fileId].Sectors * 2048, ((totalNeeded + 2047) / 2048) * 2048);
            byte[] newRaw = new byte[outLen];
            Buffer.BlockCopy(raw, 0, newRaw, 0, off1);
            for (int k = 2; k < cnt; k++)
                Buffer.BlockCopy(BitConverter.GetBytes(entryOffs[k] + delta), 0, newRaw, 8 + k * 8, 4);
            Buffer.BlockCopy(newEntry1, 0, newRaw, off1, newEntry1.Length);
            if (tailLen > 0)
                Buffer.BlockCopy(raw, tailStart, newRaw, off1 + newEntry1.Length, tailLen);

            return WriteFileWithRelocation(fs, toc, fileId, newRaw, ref nextFreeLba);
        }

        static bool PatchFieldWordWrap(FileStream fs, TocEntry[] toc, ref int nextFreeLba)
        {
            // Native PS1 MIPS word-wrap patch for Field Overlays (File 2576 & File 3100):
            // Extends English letter range from 0xB6..0xE9 (52 chars) to 0x88..0xE9 (98 chars)
            // so all 28 PT-BR accented glyphs (0x88..0xA3) and hyphen '-' (0xB4) stay glued inside words!
            bool tocDirty = false;
            foreach (int fid in new[] { 2576, 3100 })
            {
                var e = toc[fid];
                if (e.Sectors <= 0) continue;
                byte[] raw = ReadSectors(fs, e.Lba, e.Sectors);
                int nxt, typ;
                byte[] dec = DecompressSlzChunk(raw, 0, out nxt, out typ);

                // Verify exact original MIPS instructions before patching
                if (BitConverter.ToUInt32(dec, 0x2CC50) != 0x2C820055u ||
                    BitConverter.ToUInt32(dec, 0x2CC74) != 0x2C42000Bu ||
                    BitConverter.ToUInt32(dec, 0x2CC94) != 0x2602FF4Au ||
                    BitConverter.ToUInt32(dec, 0x2CC98) != 0x2C420034u ||
                    BitConverter.ToUInt32(dec, 0x2CDE0) != 0x2C420055u ||
                    BitConverter.ToUInt32(dec, 0x2CE0C) != 0x2C42000Bu ||
                    BitConverter.ToUInt32(dec, 0x2CE34) != 0x2602FF4Au ||
                    BitConverter.ToUInt32(dec, 0x2CE38) != 0x2C420034u)
                {
                    throw new Exception("Unexpected MIPS bytes at word-wrap site in File " + fid);
                }

                // 0x2CC50 & 0x2CDE0: shrink Katakana range from 0x55..0xA9 (len 0x55) to 0x55..0x87 (len 0x33)
                // so PT-BR accented letters (0x88..0xA3) are NOT intercepted as Katakana before reaching state 3!
                Buffer.BlockCopy(BitConverter.GetBytes(0x2C820033u), 0, dec, 0x2CC50, 4);
                Buffer.BlockCopy(BitConverter.GetBytes(0x2C420033u), 0, dec, 0x2CDE0, 4);
                // 0x2CC74 & 0x2CE0C: digits 0-9 only (0xAA..0xB3, len 10) -> lets '-' (0xB4) join letter state 3
                Buffer.BlockCopy(BitConverter.GetBytes(0x2C42000Au), 0, dec, 0x2CC74, 4);
                Buffer.BlockCopy(BitConverter.GetBytes(0x2C42000Au), 0, dec, 0x2CE0C, 4);
                // 0x2CC94/98 & 0x2CE34/38: letters 0x88..0xE9 (len 0x62 = 98) -> includes all 28 PT-BR accents!
                Buffer.BlockCopy(BitConverter.GetBytes(0x2602FF78u), 0, dec, 0x2CC94, 4);
                Buffer.BlockCopy(BitConverter.GetBytes(0x2C420062u), 0, dec, 0x2CC98, 4);
                Buffer.BlockCopy(BitConverter.GetBytes(0x2602FF78u), 0, dec, 0x2CE34, 4);
                Buffer.BlockCopy(BitConverter.GetBytes(0x2C420062u), 0, dec, 0x2CE38, 4);

                byte[] comp = CompressSlz(dec, typ, false);
                bool reloc = WriteFileWithRelocation(fs, toc, fid, comp, ref nextFreeLba);
                tocDirty |= reloc;
                Console.WriteLine(string.Format("  [ASM Patch] File {0,4}: native PT-BR word-wrap patched, comp={1}B ({2})",
                    fid, comp.Length, reloc ? "RELOCATED LBA=" + toc[fid].Lba : "in-place"));
            }
            return tocDirty;
        }

        static void BuildIso(string origIsoPath, string transDir, string outIsoPath, bool incremental)
        {
            if (!incremental || !File.Exists(outIsoPath))
            {
                Console.WriteLine("Copying base ISO -> " + outIsoPath);
                Directory.CreateDirectory(Path.GetDirectoryName(outIsoPath));
                File.Copy(origIsoPath, outIsoPath, true);
            }
            string cuePath = Path.ChangeExtension(outIsoPath, ".cue");
            string binName = Path.GetFileName(outIsoPath);
            File.WriteAllText(cuePath, string.Format("FILE \"{0}\" BINARY\r\n  TRACK 01 MODE2/2352\r\n    INDEX 01 00:00:00\r\n", binName), Encoding.ASCII);

            using (var fs = File.Open(outIsoPath, FileMode.Open, FileAccess.ReadWrite))
            {
                int nextFreeLba;
                var toc = ReadToc(fs, out nextFreeLba);
                LoadMasterFont(fs, toc);
                bool tocDirty = false;

                // 0) Patch native PS1 MIPS word-wrap engine for PT-BR accents + hyphens!
                tocDirty |= PatchFieldWordWrap(fs, toc, ref nextFreeLba);

                // 1) Type B: File 14 & File 1980 (check both root & sistema/)
                string f14 = File.Exists(Path.Combine(transDir, @"sistema\file_0014_newgame.txt"))
                    ? Path.Combine(transDir, @"sistema\file_0014_newgame.txt")
                    : Path.Combine(transDir, "file_0014_newgame.txt");
                if (File.Exists(f14))
                    tocDirty |= InsertTypeB(fs, toc, 14, f14, true, ref nextFreeLba);

                string f1980 = Path.Combine(transDir, @"sistema\file_1980_batalha.txt");
                if (File.Exists(f1980))
                    tocDirty |= InsertTypeB(fs, toc, 1980, f1980, true, ref nextFreeLba);

                // 2) Type C: Menus
                string menusDir = Path.Combine(transDir, "menus");
                if (Directory.Exists(menusDir))
                {
                    foreach (int cid in TypeCFileIds)
                    {
                        string mp = Path.Combine(menusDir, string.Format("file_{0:D4}.txt", cid));
                        if (File.Exists(mp))
                            tocDirty |= InsertTypeC(fs, toc, cid, mp, ref nextFreeLba);
                    }
                }

                // 3) Type D: Descriptions
                string f2271 = Path.Combine(transDir, @"descricoes\file_2271_magias.txt");
                if (File.Exists(f2271)) InsertTypeD(fs, toc, 2271, f2271);
                string f2272 = Path.Combine(transDir, @"descricoes\file_2272_itens.txt");
                if (File.Exists(f2272)) InsertTypeD(fs, toc, 2272, f2272);

                // 4) Type A: Common overrides + individual room files (supports both dialogos/FXXXX.txt and root file_XXXX_*.txt)
                var commonOverrides = LoadCommonOverrides(transDir);
                var roomFiles = new Dictionary<int, string>();
                string diagDir = Path.Combine(transDir, "dialogos");
                if (Directory.Exists(diagDir))
                {
                    foreach (string fp in Directory.GetFiles(diagDir, "F*.txt"))
                    {
                        string fn = Path.GetFileNameWithoutExtension(fp);
                        int fid;
                        if (fn.Length >= 5 && int.TryParse(fn.Substring(1, 4), out fid))
                            roomFiles[fid] = fp;
                    }
                }
                foreach (string fp in Directory.GetFiles(transDir, "file_*.txt"))
                {
                    string fn = Path.GetFileNameWithoutExtension(fp);
                    string[] parts = fn.Split('_');
                    int fid;
                    if (parts.Length >= 2 && int.TryParse(parts[1], out fid) && fid >= 3207 && !roomFiles.ContainsKey(fid))
                        roomFiles[fid] = fp;
                }

                int patchedA = 0, relocA = 0;
                var targets = (commonOverrides.Count > 0) ? GetAllTypeACandidateIds() : new List<int>(roomFiles.Keys);
                foreach (int fid in targets)
                {
                    if (toc[fid].Sectors <= 0) continue;
                    Dictionary<int, string> idxOv = null;
                    string rp;
                    if (roomFiles.TryGetValue(fid, out rp)) idxOv = LoadPartialOrFullTypeA(rp);
                    if (idxOv == null && commonOverrides.Count == 0) continue;

                    bool wasDirty = PatchTypeARoom(fs, toc, fid, idxOv, commonOverrides, ref nextFreeLba);
                    if (wasDirty) { tocDirty = true; relocA++; }
                    patchedA++;
                }
                Console.WriteLine(string.Format("  [Insert A] Processed {0} Type A room files ({1} relocated, {2} common overrides active)",
                    patchedA, relocA, commonOverrides.Count));

                if (tocDirty)
                {
                    Console.WriteLine("Updating encrypted SO2.BIN TOC (LBA 300..311)... nextFreeLba=" + nextFreeLba);
                    WriteToc(fs, toc);
                }
                Console.WriteLine("BUILD COMPLETE! Output: " + outIsoPath);
            }
        }

        // ============================================================
        // 11. VWF Pixel Width Validator
        // ============================================================
        static void CheckWidth(string isoPath, string txtPath, int maxPx)
        {
            using (var fs = File.OpenRead(isoPath))
            {
                int nf;
                var toc = ReadToc(fs, out nf);
                LoadMasterFont(fs, toc);
                string[] lines = File.ReadAllLines(txtPath, Encoding.UTF8);
                string curId = "";
                int warnings = 0;
                foreach (var ln in lines)
                {
                    if (ln.StartsWith("=== ")) { curId = ln; continue; }
                    if (ln.StartsWith("#")) continue;
                    // Strip tags & measure line chunks split by <NL>
                    string body = ln;
                    int spk = body.IndexOf("<SPEAKER>");
                    if (spk >= 0) body = body.Substring(spk + 9);
                    string[] subLines = body.Split(new[] { "<NL>" }, StringSplitOptions.None);
                    foreach (var sl in subLines)
                    {
                        int px = 0;
                        int i = 0;
                        while (i < sl.Length)
                        {
                            if (sl[i] == '<')
                            {
                                int cl = sl.IndexOf('>', i + 1);
                                if (cl > i)
                                {
                                    string tag = sl.Substring(i + 1, cl - i - 1);
                                    if (tag.StartsWith("CHAR:")) px += 36; // ~6 chars average name
                                    i = cl + 1;
                                    continue;
                                }
                            }
                            MasterGlyph mg;
                            px += MasterFontByChar.TryGetValue(sl[i], out mg) ? mg.Width : 6;
                            i++;
                        }
                        if (px > maxPx)
                        {
                            Console.WriteLine(string.Format("  [WIDTH {0}px > {1}px] {2}: {3}", px, maxPx, curId, sl));
                            warnings++;
                        }
                    }
                }
                Console.WriteLine("Width check finished: " + warnings + " warnings.");
            }
        }

        // ============================================================
        // 12. PPF 3.0 Patch Generator, Self-Verifier & Hasher
        // ============================================================
        static readonly uint[] Crc32Lut = BuildCrc32Lut();
        static uint[] BuildCrc32Lut()
        {
            uint[] lut = new uint[256];
            for (uint i = 0; i < 256; i++)
            {
                uint c = i;
                for (int j = 0; j < 8; j++)
                    c = ((c & 1) != 0) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
                lut[i] = c;
            }
            return lut;
        }

        static void PrintFileHashes(string label, string path)
        {
            uint crc = 0xFFFFFFFFu;
            long totalLen = 0;
            using (var md5 = MD5.Create())
            using (var sha1 = SHA1.Create())
            using (var fs = File.OpenRead(path))
            {
                byte[] buf = new byte[1024 * 1024];
                int r;
                while ((r = fs.Read(buf, 0, buf.Length)) > 0)
                {
                    totalLen += r;
                    for (int i = 0; i < r; i++)
                        crc = (crc >> 8) ^ Crc32Lut[(crc ^ buf[i]) & 0xFF];
                    md5.TransformBlock(buf, 0, r, null, 0);
                    sha1.TransformBlock(buf, 0, r, null, 0);
                }
                md5.TransformFinalBlock(new byte[0], 0, 0);
                sha1.TransformFinalBlock(new byte[0], 0, 0);
                crc ^= 0xFFFFFFFFu;
                Console.WriteLine(string.Format("{0} ({1:N0} bytes)", label, totalLen));
                Console.WriteLine("  CRC32: " + crc.ToString("X8"));
                Console.WriteLine("  MD5:   " + BitConverter.ToString(md5.Hash).Replace("-", "").ToLowerInvariant());
                Console.WriteLine("  SHA-1: " + BitConverter.ToString(sha1.Hash).Replace("-", "").ToLowerInvariant());
            }
        }

        static void MakePpf3(string origPath, string modPath, string ppfPath, string desc)
        {
            long lenA = new FileInfo(origPath).Length;
            long lenB = new FileInfo(modPath).Length;
            if (lenA != lenB)
                throw new Exception("PPF3 requires identical image sizes: " + lenA + " vs " + lenB);

            Directory.CreateDirectory(Path.GetDirectoryName(ppfPath));
            long records = 0, patchedBytes = 0;
            using (var fa = File.OpenRead(origPath))
            using (var fb = File.OpenRead(modPath))
            using (var fp = File.Create(ppfPath))
            {
                // PPF 3.0 Header (60 bytes) + 1024-byte blockcheck at 0x9320 (BIN/ISO imagetype=0x00)
                byte[] hdr = new byte[60];
                hdr[0] = (byte)'P'; hdr[1] = (byte)'P'; hdr[2] = (byte)'F'; hdr[3] = (byte)'3'; hdr[4] = (byte)'0';
                hdr[5] = 0x02; // encoding method 2 (PPF 3.0)
                for (int k = 6; k < 56; k++) hdr[k] = 0x20;
                byte[] db = Encoding.ASCII.GetBytes(desc);
                Buffer.BlockCopy(db, 0, hdr, 6, Math.Min(50, db.Length));
                hdr[56] = 0x00; // imagetype = 0x00 (BIN/ISO -> blockcheck @ 0x9320)
                hdr[57] = 0x01; // blockcheck enabled
                hdr[58] = 0x00; // undo disabled
                hdr[59] = 0x00; // dummy
                fp.Write(hdr, 0, 60);

                byte[] blk = new byte[1024];
                fa.Seek(0x9320, SeekOrigin.Begin);
                if (fa.Read(blk, 0, 1024) != 1024) throw new Exception("Failed reading blockcheck @ 0x9320");
                fp.Write(blk, 0, 1024);

                fa.Seek(0, SeekOrigin.Begin);
                fb.Seek(0, SeekOrigin.Begin);
                const int chunkSize = 4 * 1024 * 1024;
                byte[] ba = new byte[chunkSize];
                byte[] bb = new byte[chunkSize];
                long baseOff = 0;
                while (baseOff < lenA)
                {
                    int toRead = (int)Math.Min(chunkSize, lenA - baseOff);
                    int ra = fa.Read(ba, 0, toRead);
                    int rb = fb.Read(bb, 0, toRead);
                    if (ra != toRead || rb != toRead) throw new Exception("Short read during PPF diff");
                    int i = 0;
                    while (i < toRead)
                    {
                        if (ba[i] == bb[i]) { i++; continue; }
                        int runStart = i;
                        int runEnd = i;
                        // Coalesce tiny equal gaps (<= 9 bytes) inside a <= 255-byte record so PPF stays compact!
                        while (runEnd < toRead && (runEnd - runStart) < 255)
                        {
                            if (ba[runEnd] != bb[runEnd]) { runEnd++; continue; }
                            int eq = 0;
                            while (runEnd + eq < toRead && ba[runEnd + eq] == bb[runEnd + eq] && eq <= 10) eq++;
                            if (eq <= 9 && (runEnd + eq - runStart) < 255 && (runEnd + eq) < toRead)
                                runEnd += eq;
                            else
                                break;
                        }
                        int runLen = runEnd - runStart;
                        long off64 = baseOff + runStart;
                        fp.Write(BitConverter.GetBytes(off64), 0, 8);
                        fp.WriteByte((byte)runLen);
                        fp.Write(bb, runStart, runLen);
                        records++;
                        patchedBytes += runLen;
                        i = runEnd;
                    }
                    baseOff += toRead;
                }
            }

            // Self-verify PPF 3.0 bit-exact against origPath + modPath!
            Console.WriteLine(string.Format("  [PPF3] Generated {0} ({1:N0} bytes, {2:N0} records, {3:N0} patched bytes)",
                ppfPath, new FileInfo(ppfPath).Length, records, patchedBytes));
            VerifyPpf3(origPath, modPath, ppfPath);
            PrintFileHashes("Disco 1 original", origPath);
            PrintFileHashes("Disco 1 depois do patch", modPath);
            PrintFileHashes("Patch PPF 3.0", ppfPath);
        }

        static void VerifyPpf3(string origPath, string modPath, string ppfPath)
        {
            using (var fa = File.OpenRead(origPath))
            using (var fb = File.OpenRead(modPath))
            using (var fp = File.OpenRead(ppfPath))
            {
                byte[] hdr = new byte[60];
                fp.Read(hdr, 0, 60);
                if (Encoding.ASCII.GetString(hdr, 0, 5) != "PPF30" || hdr[5] != 2 || hdr[56] != 0 || hdr[57] != 1)
                    throw new Exception("PPF3 header verification failed!");
                byte[] blkPpf = new byte[1024], blkOrig = new byte[1024];
                fp.Read(blkPpf, 0, 1024);
                fa.Seek(0x9320, SeekOrigin.Begin);
                fa.Read(blkOrig, 0, 1024);
                for (int k = 0; k < 1024; k++)
                    if (blkPpf[k] != blkOrig[k]) throw new Exception("PPF3 blockcheck mismatch at " + k);

                // Stream-verify every byte of orig + ppf == mod!
                long totalLen = fa.Length;
                fa.Seek(0, SeekOrigin.Begin);
                fb.Seek(0, SeekOrigin.Begin);
                long curOff = 0;
                byte[] recHdr = new byte[9];
                byte[] recData = new byte[255];
                byte[] cmpA = new byte[65536];
                byte[] cmpB = new byte[65536];

                while (fp.Position < fp.Length)
                {
                    if (fp.Read(recHdr, 0, 9) != 9) throw new Exception("Truncated PPF3 record header");
                    long off64 = BitConverter.ToInt64(recHdr, 0);
                    int rlen = recHdr[8];
                    if (fp.Read(recData, 0, rlen) != rlen) throw new Exception("Truncated PPF3 record data");

                    // Verify unmodified gap [curOff .. off64)
                    while (curOff < off64)
                    {
                        int n = (int)Math.Min(cmpA.Length, off64 - curOff);
                        fa.Read(cmpA, 0, n);
                        fb.Read(cmpB, 0, n);
                        for (int k = 0; k < n; k++)
                            if (cmpA[k] != cmpB[k]) throw new Exception("Unpatched diff at offset 0x" + (curOff + k).ToString("X"));
                        curOff += n;
                    }
                    // Verify patched span [off64 .. off64 + rlen)
                    fa.Seek(rlen, SeekOrigin.Current);
                    fb.Read(cmpB, 0, rlen);
                    for (int k = 0; k < rlen; k++)
                        if (recData[k] != cmpB[k]) throw new Exception("Patched mismatch at offset 0x" + (off64 + k).ToString("X"));
                    curOff += rlen;
                }
                while (curOff < totalLen)
                {
                    int n = (int)Math.Min(cmpA.Length, totalLen - curOff);
                    fa.Read(cmpA, 0, n);
                    fb.Read(cmpB, 0, n);
                    for (int k = 0; k < n; k++)
                        if (cmpA[k] != cmpB[k]) throw new Exception("Trailing unpatched diff at offset 0x" + (curOff + k).ToString("X"));
                    curOff += n;
                }
                Console.WriteLine("  [PPF3] SELF-VERIFY PASSED: 100% bit-exact across all " + totalLen.ToString("N0") + " bytes!");
            }
        }

        static int Main(string[] args)
        {
            if (args.Length < 2)
            {
                Console.WriteLine("SO2Tool v2.0 - Star Ocean: The Second Story (PS1) Translation Suite");
                Console.WriteLine("Usage:");
                Console.WriteLine("  SO2Tool extract-all <iso.bin> <outDir>");
                Console.WriteLine("  SO2Tool build-iso   <origIso.bin> <transDir> <outIso.bin> [--update]");
                Console.WriteLine("  SO2Tool check-width <iso.bin> <file.txt> [maxPx=220]");
                return 1;
            }
            string cmd = args[0].ToLowerInvariant();
            try
            {
                if (cmd == "extract-all") ExtractAll(args[1], args[2]);
                else if (cmd == "build-iso") BuildIso(args[1], args[2], args[3], args.Length > 4 && args[4] == "--update");
                else if (cmd == "check-width") CheckWidth(args[1], args[2], args.Length > 3 ? int.Parse(args[3]) : 220);
                else if (cmd == "make-ppf") MakePpf3(args[1], args[2], args[3], args.Length > 4 ? args[4] : "Star Ocean 2 (Disc 1) PT-BR Beta - ZoomieBRA");
                else { Console.WriteLine("Unknown command: " + cmd); return 1; }
                return 0;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("ERROR: " + ex.Message);
                Console.Error.WriteLine(ex.StackTrace);
                return 2;
            }
        }
    }
}
