using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using SevenZip.Compression.LZMA;

namespace VMPUnpacker
{
    // PACKER_INFO structure
    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    public struct PackerInfo
    {
        public uint Src;
        public uint Dst;
    }

    // PE structures
    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    public struct ImageDosHeader
    {
        public ushort e_magic;
        public ushort e_cblp;
        public ushort e_cp;
        public ushort e_crlc;
        public ushort e_cparhdr;
        public ushort e_minalloc;
        public ushort e_maxalloc;
        public ushort e_ss;
        public ushort e_sp;
        public ushort e_csum;
        public ushort e_ip;
        public ushort e_cs;
        public ushort e_lfarlc;
        public ushort e_ovno;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 4)]
        public ushort[] e_res;
        public ushort e_oemid;
        public ushort e_oeminfo;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 10)]
        public ushort[] e_res2;
        public uint e_lfanew;
    }

    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    public struct ImageFileHeader
    {
        public ushort Machine;
        public ushort NumberOfSections;
        public uint TimeDateStamp;
        public uint PointerToSymbolTable;
        public uint NumberOfSymbols;
        public ushort SizeOfOptionalHeader;
        public ushort Characteristics;
    }

    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    public struct ImageOptionalHeader32
    {
        public ushort Magic;
        public byte MajorLinkerVersion;
        public byte MinorLinkerVersion;
        public uint SizeOfCode;
        public uint SizeOfInitializedData;
        public uint SizeOfUninitializedData;
        public uint AddressOfEntryPoint;
        public uint BaseOfCode;
        public uint BaseOfData;
        public uint ImageBase;
        public uint SectionAlignment;
        public uint FileAlignment;
        public ushort MajorOperatingSystemVersion;
        public ushort MinorOperatingSystemVersion;
        public ushort MajorImageVersion;
        public ushort MinorImageVersion;
        public ushort MajorSubsystemVersion;
        public ushort MinorSubsystemVersion;
        public uint Win32VersionValue;
        public uint SizeOfImage;
        public uint SizeOfHeaders;
        public uint CheckSum;
        public ushort Subsystem;
        public ushort DllCharacteristics;
        public uint SizeOfStackReserve;
        public uint SizeOfStackCommit;
        public uint SizeOfHeapReserve;
        public uint SizeOfHeapCommit;
        public uint LoaderFlags;
        public uint NumberOfRvaAndSizes;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
        public ImageDataDirectory[] DataDirectory;
    }

    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    public struct ImageDataDirectory
    {
        public uint VirtualAddress;
        public uint Size;
    }

    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    public struct ImageNtHeaders32
    {
        public uint Signature;
        public ImageFileHeader FileHeader;
        public ImageOptionalHeader32 OptionalHeader;
    }

    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    public struct ImageSectionHeader
    {
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 8)]
        public byte[] Name;
        public uint VirtualSize;
        public uint VirtualAddress;
        public uint SizeOfRawData;
        public uint PointerToRawData;
        public uint PointerToRelocations;
        public uint PointerToLinenumbers;
        public ushort NumberOfRelocations;
        public ushort NumberOfLinenumbers;
        public uint Characteristics;
    }

    public class VMPUnpacker
    {
        private const ushort IMAGE_DOS_SIGNATURE = 0x5A4D;
        private const uint IMAGE_NT_SIGNATURE = 0x00004550;
        private const uint IMAGE_SCN_CNT_UNINITIALIZED_DATA = 0x00000080;
        private const int LZMA_PROPERTIES_SIZE = 5;
        private const int VMP_KEY_ROTATION = 7;

        private static readonly byte[] VMP_LZMA_PROPERTIES = { 0x5D, 0x00, 0x00, 0x00, 0x01 };

        private const uint DEFAULT_MAX_BLOCK_SIZE = 512u * 1024 * 1024;
        private const uint DEFAULT_MAX_IMAGE_SIZE = 1024u * 1024 * 1024;
        private const uint DEFAULT_MAX_DICTIONARY_SIZE = 256u * 1024 * 1024;

        public static string ToHexString<T>(T val, bool prefix = true)
        {
            string hexStr = Convert.ToString(Convert.ToInt64(val), 16).ToUpper();
            return prefix ? "0x" + hexStr : hexStr;
        }

        public static uint RVAtoRawOffset(uint rva, ImageNtHeaders32 ntHeaders, byte[] fileBuffer, string contextInfo = "")
        {
            var sections = ReadSectionHeaders(fileBuffer, ntHeaders);

            if (rva < ntHeaders.OptionalHeader.SizeOfHeaders)
            {
                if (rva >= fileBuffer.Length)
                {
                    throw new Exception($"RVAtoRawOffset Error ({contextInfo}): Header RVA {ToHexString(rva)} is out of file buffer bounds ({ToHexString(fileBuffer.Length)}).");
                }
                return rva;
            }

            for (int i = 0; i < ntHeaders.FileHeader.NumberOfSections; i++)
            {
                var currentSection = sections[i];
                // Use the larger of the virtual and raw extent, matching the
                // reference unpacker, so metadata placed beyond VirtualSize but
                // still within raw data resolves correctly.
                uint mappedSize = Math.Max(
                    currentSection.VirtualSize, currentSection.SizeOfRawData);
                if (rva >= currentSection.VirtualAddress &&
                    rva < currentSection.VirtualAddress + mappedSize)
                {
                    if (currentSection.PointerToRawData != 0)
                    {
                        uint offsetInSectionVirtual = rva - currentSection.VirtualAddress;
                        if (offsetInSectionVirtual < currentSection.SizeOfRawData)
                        {
                            uint rawOffset = currentSection.PointerToRawData + offsetInSectionVirtual;
                            if (rawOffset >= fileBuffer.Length)
                            {
                                string sectionName = Encoding.ASCII.GetString(currentSection.Name).TrimEnd('\0');
                                throw new Exception($"RVAtoRawOffset Error ({contextInfo}): Calculated raw offset {ToHexString(rawOffset)} for RVA {ToHexString(rva)} in section '{sectionName}' is out of file buffer bounds ({ToHexString(fileBuffer.Length)}).");
                            }
                            return rawOffset;
                        }
                        else
                        {
                            string sectionName = Encoding.ASCII.GetString(currentSection.Name).TrimEnd('\0');
                            throw new Exception($"RVAtoRawOffset Error ({contextInfo}): RVA {ToHexString(rva)} is in virtual-only part of section '{sectionName}'.");
                        }
                    }
                    else
                    {
                        string sectionName = Encoding.ASCII.GetString(currentSection.Name).TrimEnd('\0');
                        throw new Exception($"RVAtoRawOffset Error ({contextInfo}): RVA {ToHexString(rva)} is in section '{sectionName}' which has no raw data (PointerToRawData is 0).");
                    }
                }
            }

            throw new Exception($"RVAtoRawOffset Error ({contextInfo}): RVA {ToHexString(rva)} not found in PE headers or any section.");
        }

        public static IEnumerable<int> FindAllOccurrences(byte[] data, byte[] pattern)
        {
            if (pattern == null || pattern.Length == 0 ||
                data == null || data.Length < pattern.Length)
            {
                yield break;
            }

            for (int i = 0; i <= data.Length - pattern.Length; i++)
            {
                bool match = true;
                for (int j = 0; j < pattern.Length; j++)
                {
                    if (data[i + j] != pattern[j])
                    {
                        match = false;
                        break;
                    }
                }
                if (match)
                {
                    yield return i;
                }
            }
        }

        public static uint RotateLeft32(uint value, int count)
        {
            count &= 31;
            return (value << count) | (value >> ((32 - count) & 31));
        }

        public static T ReadStruct<T>(byte[] data, int offset) where T : struct
        {
            int size = Marshal.SizeOf<T>();
            if (offset + size > data.Length)
                throw new Exception($"Cannot read {typeof(T).Name} at offset {offset}: insufficient data");

            IntPtr ptr = Marshal.AllocHGlobal(size);
            try
            {
                Marshal.Copy(data, offset, ptr, size);
                return Marshal.PtrToStructure<T>(ptr);
            }
            finally
            {
                Marshal.FreeHGlobal(ptr);
            }
        }

        public static void WriteStruct<T>(byte[] data, int offset, T structure) where T : struct
        {
            int size = Marshal.SizeOf<T>();
            if (offset + size > data.Length)
                throw new Exception($"Cannot write {typeof(T).Name} at offset {offset}: insufficient space");

            IntPtr ptr = Marshal.AllocHGlobal(size);
            try
            {
                Marshal.StructureToPtr(structure, ptr, false);
                Marshal.Copy(ptr, data, offset, size);
            }
            finally
            {
                Marshal.FreeHGlobal(ptr);
            }
        }

        public static ImageSectionHeader[] ReadSectionHeaders(byte[] data, ImageNtHeaders32 ntHeaders)
        {
            int sectionsOffset = (int)ntHeaders.FileHeader.SizeOfOptionalHeader +
                                Marshal.OffsetOf<ImageNtHeaders32>("OptionalHeader").ToInt32() +
                                Marshal.OffsetOf<ImageDosHeader>("e_lfanew").ToInt32() + 4; // Skip DOS header and NT signature

            var dosHeader = ReadStruct<ImageDosHeader>(data, 0);
            sectionsOffset = (int)dosHeader.e_lfanew + Marshal.SizeOf<uint>() + Marshal.SizeOf<ImageFileHeader>() + ntHeaders.FileHeader.SizeOfOptionalHeader;

            var sections = new ImageSectionHeader[ntHeaders.FileHeader.NumberOfSections];
            for (int i = 0; i < ntHeaders.FileHeader.NumberOfSections; i++)
            {
                sections[i] = ReadStruct<ImageSectionHeader>(data, sectionsOffset + i * Marshal.SizeOf<ImageSectionHeader>());
            }
            return sections;
        }

        public static bool IsPackedSection(ImageSectionHeader section)
        {
            return section.VirtualAddress > 0 &&
                section.VirtualSize > 0 &&
                section.SizeOfRawData == 0 &&
                section.PointerToRawData == 0 &&
                (section.Characteristics & IMAGE_SCN_CNT_UNINITIALIZED_DATA) == 0;
        }

        public static uint[] FileOffsetToRvas(byte[] data, ImageNtHeaders32 ntHeaders, uint fileOffset, uint size)
        {
            var result = new List<uint>();
            uint sizeOfHeaders = ntHeaders.OptionalHeader.SizeOfHeaders;
            var sections = ReadSectionHeaders(data, ntHeaders);

            if (fileOffset < sizeOfHeaders &&
                fileOffset + size <= Math.Min(sizeOfHeaders, (uint)data.Length))
            {
                result.Add(fileOffset);
            }

            foreach (var section in sections)
            {
                if (section.PointerToRawData == 0 || section.SizeOfRawData == 0)
                {
                    continue;
                }
                if (fileOffset >= section.PointerToRawData &&
                    fileOffset + size <= section.PointerToRawData + section.SizeOfRawData)
                {
                    result.Add(section.VirtualAddress + fileOffset - section.PointerToRawData);
                }
            }

            return result.Distinct().ToArray();
        }

        public static bool TryReadRva(byte[] data, ImageNtHeaders32 ntHeaders, uint rva, uint size, out byte[]? bytes)
        {
            bytes = null;
            try
            {
                uint rawOffset = RVAtoRawOffset(rva, ntHeaders, data);
                if (rawOffset + size > (uint)data.Length)
                {
                    return false;
                }

                bytes = new byte[size];
                Array.Copy(data, (int)rawOffset, bytes, 0, (int)size);
                return true;
            }
            catch
            {
                return false;
            }
        }

        public static uint DestinationCapacity(ImageSectionHeader[] sections, uint sizeOfImage, uint destinationRva)
        {
            uint nextSectionRva = sizeOfImage;
            foreach (var section in sections)
            {
                if (section.VirtualAddress > destinationRva &&
                    section.VirtualAddress < nextSectionRva)
                {
                    nextSectionRva = section.VirtualAddress;
                }
            }

            uint end = Math.Min(nextSectionRva, sizeOfImage);
            return end > destinationRva ? end - destinationRva : 0;
        }

        public static bool TryDecodeLzmaBlock(
            byte[] data,
            ImageNtHeaders32 ntHeaders,
            uint sourceRva,
            uint maxOutputSize,
            byte[]? lzmaProps,
            out byte[]? output,
            out uint compressedSize)
        {
            output = null;
            compressedSize = 0;
            if (lzmaProps == null || maxOutputSize <= 0)
            {
                return false;
            }

            try
            {
                uint sourceOffset = RVAtoRawOffset(sourceRva, ntHeaders, data, "Compressed stream");
                if (sourceOffset >= (uint)data.Length)
                {
                    return false;
                }
                if (data.Length - (int)sourceOffset < 6)
                {
                    return false; // LZMA stream is implausibly short
                }

                var decoder = new SevenZip.Compression.LZMA.Decoder();
                decoder.SetDecoderProperties(lzmaProps);

                using (var compressedStream = new MemoryStream(
                    data, (int)sourceOffset, data.Length - (int)sourceOffset))
                using (var outputStream = new MemoryStream())
                {
                    decoder.Code(compressedStream, outputStream, -1, maxOutputSize + 1, null);

                    output = outputStream.ToArray();
                    if (output.Length == 0 || output.Length > maxOutputSize)
                    {
                        return false;
                    }

                    // MemoryStream.Position is relative to its origin (sourceOffset),
                    // so it already equals the number of compressed bytes consumed.
                    compressedSize = (uint)Math.Max(0, compressedStream.Position);
                    if (compressedSize < 6)
                    {
                        return false;
                    }
                }
                return true;
            }
            catch
            {
                return false;
            }
        }

        public class LzmaProperties
        {
            public int Lc { get; set; }
            public int Lp { get; set; }
            public int Pb { get; set; }
            public uint DictionarySize { get; set; }

            public static bool TryParse(byte[]? raw, out LzmaProperties? props)
            {
                props = null;
                if (raw == null || raw.Length != LZMA_PROPERTIES_SIZE)
                {
                    return false;
                }

                byte value = raw[0];
                if (value >= 9 * 5 * 5)
                {
                    return false;
                }

                int lc = value % 9;
                int remainder = value / 9;
                int lp = remainder % 5;
                int pb = remainder / 5;

                uint dictionarySize = Math.Max(BitConverter.ToUInt32(raw, 1), 4096u);
                if (dictionarySize > DEFAULT_MAX_DICTIONARY_SIZE)
                {
                    return false;
                }

                props = new LzmaProperties
                {
                    Lc = lc,
                    Lp = lp,
                    Pb = pb,
                    DictionarySize = dictionarySize
                };
                return true;
            }
        }

        public class PackedBlock
        {
            public uint SourceRva { get; set; }
            public uint EncodedDestination { get; set; }
            public uint DestinationRva { get; set; }
            public uint CompressedSize { get; set; }
            public required byte[] DecompressedData { get; set; }
        }

        public class PackerTable
        {
            public int FileOffset { get; set; }
            public uint PropertiesRva { get; set; }
            public required LzmaProperties Properties { get; set; }
            public required string FormatName { get; set; }
            public uint? DestinationKey { get; set; }
            public required List<PackedBlock> Blocks { get; set; }
        }

        public static PackerTable? TryParseTableCandidate(
            byte[] data,
            ImageNtHeaders32 ntHeaders,
            ImageSectionHeader[] sections,
            int tableOffset,
            uint propertiesRva,
            int firstBlockDelta,
            IReadOnlyList<uint> expectedDestinations,
            bool encryptedDestinations,
            string formatName,
            uint maxBlockSize)
        {
            if (!TryReadRva(data, ntHeaders, propertiesRva, LZMA_PROPERTIES_SIZE, out byte[]? propsRaw))
            {
                return null;
            }
            if (!LzmaProperties.TryParse(propsRaw, out LzmaProperties? parsedProperties))
            {
                return null;
            }
            LzmaProperties properties = parsedProperties!;

            int blockCount = expectedDestinations.Count;
            if (blockCount == 0)
            {
                return null;
            }

            int blocksOffset = tableOffset + firstBlockDelta;
            int tableEnd = blocksOffset + blockCount * 8;
            if (tableOffset < 0 || blocksOffset < 0 || tableEnd > data.Length)
            {
                return null;
            }

            var rawBlocks = new (uint Src, uint EncodedDst)[blockCount];
            for (int i = 0; i < blockCount; i++)
            {
                rawBlocks[i] = (
                    BitConverter.ToUInt32(data, blocksOffset + i * 8),
                    BitConverter.ToUInt32(data, blocksOffset + i * 8 + 4)
                );
            }

            uint? destinationKey = null;
            uint key = 0;
            bool encrypted = encryptedDestinations;
            if (encrypted)
            {
                // Recover the first effective key from the RVA of the first
                // packed PE section. A zero key is the legacy plaintext
                // representation, not a useful rotating-XOR candidate.
                key = rawBlocks[0].EncodedDst ^ expectedDestinations[0];
                if (key == 0)
                {
                    return null;
                }
                destinationKey = key;
            }

            var decodedDestinations = new uint[blockCount];
            for (int i = 0; i < blockCount; i++)
            {
                uint destination;
                if (encrypted)
                {
                    destination = rawBlocks[i].EncodedDst ^ key;
                    key = RotateLeft32(key, VMP_KEY_ROTATION);
                }
                else
                {
                    destination = rawBlocks[i].EncodedDst;
                }

                if (destination != expectedDestinations[i])
                {
                    return null;
                }
                decodedDestinations[i] = destination;
            }

            var blocks = new List<PackedBlock>();
            for (int i = 0; i < blockCount; i++)
            {
                uint sourceRva = rawBlocks[i].Src;
                uint destination = decodedDestinations[i];

                uint available = DestinationCapacity(
                    sections, ntHeaders.OptionalHeader.SizeOfImage, destination);
                if (available <= 0)
                {
                    return null;
                }

                uint maxOutputSize = Math.Min(maxBlockSize, available);
                if (!TryDecodeLzmaBlock(
                        data, ntHeaders, sourceRva, maxOutputSize, propsRaw,
                        out byte[]? output, out uint compressedSize))
                {
                    return null;
                }
                if (output == null || output.Length == 0)
                {
                    return null;
                }

                blocks.Add(new PackedBlock
                {
                    SourceRva = sourceRva,
                    EncodedDestination = rawBlocks[i].EncodedDst,
                    DestinationRva = destination,
                    CompressedSize = compressedSize,
                    DecompressedData = output
                });
            }

            return new PackerTable
            {
                FileOffset = tableOffset,
                PropertiesRva = propertiesRva,
                Properties = properties,
                FormatName = formatName,
                DestinationKey = destinationKey,
                Blocks = blocks
            };
        }

        public static List<PackerTable> FindLegacyCandidatesByDestinations(
            byte[] data,
            ImageNtHeaders32 ntHeaders,
            ImageSectionHeader[] sections,
            IReadOnlyList<uint> expectedDestinations,
            uint maxBlockSize)
        {
            var candidates = new List<PackerTable>();
            if (expectedDestinations.Count == 0)
            {
                return candidates;
            }

            byte[] firstDestinationBytes = BitConverter.GetBytes(expectedDestinations[0]);
            foreach (int destinationOffset in FindAllOccurrences(data, firstDestinationBytes))
            {
                int firstBlockOffset = destinationOffset - 4;
                int tableOffset = firstBlockOffset - 8;
                if (tableOffset < 0)
                {
                    continue;
                }
                if (tableOffset + 8 + expectedDestinations.Count * 8 > data.Length)
                {
                    continue;
                }

                bool matches = true;
                for (int i = 0; i < expectedDestinations.Count; i++)
                {
                    uint storedDestination = BitConverter.ToUInt32(
                        data, firstBlockOffset + i * 8 + 4);
                    if (storedDestination != expectedDestinations[i])
                    {
                        matches = false;
                        break;
                    }
                }
                if (!matches)
                {
                    continue;
                }

                uint propertiesRva = BitConverter.ToUInt32(data, tableOffset);
                uint propertiesSize = BitConverter.ToUInt32(data, tableOffset + 4);
                if (propertiesSize != LZMA_PROPERTIES_SIZE)
                {
                    continue;
                }

                var candidate = TryParseTableCandidate(
                    data, ntHeaders, sections, tableOffset, propertiesRva, 8,
                    expectedDestinations, false, "legacy plaintext PACKER_INFO",
                    maxBlockSize);
                if (candidate != null)
                {
                    candidates.Add(candidate);
                }
            }

            return candidates;
        }

        public static PackerTable FindPackerTable(
            byte[] data,
            ImageNtHeaders32 ntHeaders,
            ImageSectionHeader[] sections,
            IReadOnlyList<uint> expectedDestinations,
            uint maxBlockSize)
        {
            if (expectedDestinations.Count == 0)
            {
                throw new Exception("No packed PE sections were identified");
            }

            var candidates = new List<PackerTable>();

            foreach (int propertiesOffset in FindAllOccurrences(data, VMP_LZMA_PROPERTIES))
            {
                foreach (uint propertiesRva in FileOffsetToRvas(
                    data, ntHeaders, (uint)propertiesOffset, LZMA_PROPERTIES_SIZE))
                {
                    byte[] encodedPropertiesRva = BitConverter.GetBytes(propertiesRva);
                    foreach (int tableOffset in FindAllOccurrences(data, encodedPropertiesRva))
                    {
                        var compactCandidate = TryParseTableCandidate(
                            data, ntHeaders, sections, tableOffset, propertiesRva, 4,
                            expectedDestinations, true,
                            "VMProtect 3.9.5 compact rotating-XOR destinations",
                            maxBlockSize);
                        if (compactCandidate != null)
                        {
                            candidates.Add(compactCandidate);
                        }

                        if (tableOffset + 8 > data.Length)
                        {
                            continue;
                        }
                        uint propertiesSize = BitConverter.ToUInt32(data, tableOffset + 4);
                        if (propertiesSize != LZMA_PROPERTIES_SIZE)
                        {
                            continue;
                        }

                        var legacyCandidate = TryParseTableCandidate(
                            data, ntHeaders, sections, tableOffset, propertiesRva, 8,
                            expectedDestinations, false, "legacy plaintext PACKER_INFO",
                            maxBlockSize);
                        if (legacyCandidate != null)
                        {
                            candidates.Add(legacyCandidate);
                        }
                    }
                }
            }

            // Preserve compatibility with legacy files whose properties are not the
            // VMProtect default. The old destination sequence is still a strong
            // locator, and every resulting stream is validated.
            if (candidates.Count == 0)
            {
                candidates.AddRange(
                    FindLegacyCandidatesByDestinations(
                        data, ntHeaders, sections, expectedDestinations, maxBlockSize));
            }

            if (candidates.Count == 0)
            {
                throw new Exception(
                    "No valid VMProtect packer table was found; the file may use " +
                    "a different metadata/key scheme");
            }
            if (candidates.Count > 1)
            {
                string descriptions = string.Join(", ", candidates.Select(c =>
                    $"0x{c.FileOffset:x} ({c.FormatName})"));
                throw new Exception(
                    $"Multiple valid packer tables were found: {descriptions}");
            }

            return candidates[0];
        }

        public static void DescribeTable(PackerTable table, List<ImageSectionHeader> packedSections)
        {
            Console.WriteLine($"Packer table: file offset 0x{table.FileOffset:x}");
            Console.WriteLine(
                $"Format: {table.FormatName}; properties RVA=0x{table.PropertiesRva:x}, " +
                $"lc={table.Properties.Lc}, lp={table.Properties.Lp}, pb={table.Properties.Pb}, " +
                $"dict=0x{table.Properties.DictionarySize:x}");
            if (table.DestinationKey.HasValue)
            {
                Console.WriteLine(
                    $"Destination key[0]=0x{table.DestinationKey.Value:x8}; ROL={VMP_KEY_ROTATION}");
            }

            for (int i = 0; i < packedSections.Count && i < table.Blocks.Count; i++)
            {
                var section = packedSections[i];
                var block = table.Blocks[i];
                string name = Encoding.ASCII.GetString(section.Name).TrimEnd('\0');
                Console.WriteLine(
                    $"Block {i + 1:D2} {name}: src=0x{block.SourceRva:x}, " +
                    $"encoded_dst=0x{block.EncodedDestination:x8}, " +
                    $"dst=0x{block.DestinationRva:x}, " +
                    $"compressed=0x{block.CompressedSize:x}, " +
                    $"uncompressed=0x{block.DecompressedData.Length:x}");
            }
        }

        public static byte[] BuildUnpackedImage(
            byte[] packedPeData,
            ImageDosHeader dosHeader,
            ImageNtHeaders32 ntHeaders,
            ImageSectionHeader[] sections,
            List<ImageSectionHeader> packedSections,
            PackerTable table,
            uint sizeOfImage,
            uint sizeOfHeaders)
        {
            if (sizeOfHeaders > (uint)packedPeData.Length)
            {
                throw new Exception("SizeOfHeaders exceeds the packed file");
            }
            if (sizeOfHeaders > sizeOfImage)
            {
                throw new Exception("SizeOfHeaders exceeds SizeOfImage");
            }

            byte[] output = new byte[sizeOfImage];
            Array.Copy(packedPeData, 0, output, 0, (int)sizeOfHeaders);

            var blocksByDestination = table.Blocks.ToDictionary(b => b.DestinationRva);
            var packedVirtualAddresses = new HashSet<uint>(
                packedSections.Select(s => s.VirtualAddress));

            for (int i = 0; i < sections.Length; i++)
            {
                var section = sections[i];
                uint virtualAddress = section.VirtualAddress;
                uint virtualSize = section.VirtualSize;
                uint rawSize = section.SizeOfRawData;
                uint rawOffset = section.PointerToRawData;
                string name = Encoding.ASCII.GetString(section.Name).TrimEnd('\0');

                if (rawSize > 0)
                {
                    if (rawOffset == 0)
                    {
                        throw new Exception(
                            $"Section {name} has raw data but a zero file offset");
                    }
                    if (rawOffset + rawSize > (uint)packedPeData.Length)
                    {
                        throw new Exception(
                            $"Section {name} raw data exceeds the input file");
                    }
                    if (virtualAddress + rawSize > sizeOfImage)
                    {
                        throw new Exception(
                            $"Section {name} raw data exceeds SizeOfImage");
                    }

                    Array.Copy(
                        packedPeData, (int)rawOffset, output, (int)virtualAddress, (int)rawSize);
                }

                PackedBlock? block;
                blocksByDestination.TryGetValue(virtualAddress, out block);
                if (block != null)
                {
                    uint blockEnd = virtualAddress + (uint)block.DecompressedData.Length;
                    if (blockEnd > sizeOfImage)
                    {
                        throw new Exception(
                            $"Decompressed section {name} exceeds SizeOfImage");
                    }
                    Array.Copy(
                        block.DecompressedData, 0, output, (int)virtualAddress,
                        block.DecompressedData.Length);
                }

                if (packedVirtualAddresses.Contains(virtualAddress) && block == null)
                {
                    throw new Exception(
                        $"Packed section {name} has no decompressed block");
                }

                uint restoredRawSize;
                uint restoredRawOffset;
                if (block != null)
                {
                    restoredRawSize = (uint)block.DecompressedData.Length;
                    restoredRawOffset = virtualAddress;
                }
                else if (rawSize > 0)
                {
                    restoredRawSize = rawSize;
                    restoredRawOffset = virtualAddress;
                }
                else if ((section.Characteristics & IMAGE_SCN_CNT_UNINITIALIZED_DATA) != 0)
                {
                    // BSS section: materialize as zero-filled, no raw data.
                    restoredRawSize = 0;
                    restoredRawOffset = 0;
                }
                else if (virtualSize > 0)
                {
                    // A non-BSS zero-raw section not listed in the packer table is
                    // materialized as zero-filled data in the memory-layout file.
                    restoredRawSize = virtualSize;
                    restoredRawOffset = virtualAddress;
                }
                else
                {
                    restoredRawSize = 0;
                    restoredRawOffset = 0;
                }

                uint sectionHeaderOffset =
                    dosHeader.e_lfanew + 4u + (uint)Marshal.SizeOf<ImageFileHeader>() +
                    ntHeaders.FileHeader.SizeOfOptionalHeader +
                    (uint)i * (uint)Marshal.SizeOf<ImageSectionHeader>();
                if (sectionHeaderOffset + 40 > (uint)output.Length)
                {
                    throw new Exception(
                        $"Section header for {name} exceeds the output image");
                }

                byte[] restoredRawSizeBytes = BitConverter.GetBytes(restoredRawSize);
                byte[] restoredRawOffsetBytes = BitConverter.GetBytes(restoredRawOffset);
                Array.Copy(restoredRawSizeBytes, 0, output, (int)sectionHeaderOffset + 16, 4);
                Array.Copy(restoredRawOffsetBytes, 0, output, (int)sectionHeaderOffset + 20, 4);
            }

            // The original checksum no longer describes the rebuilt image. A zero
            // checksum is valid for ordinary user-mode executables. CheckSum is at
            // optional-header offset 0x40 in both PE32 and PE32+.
            uint optionalHeaderOffset =
                dosHeader.e_lfanew + 4u + (uint)Marshal.SizeOf<ImageFileHeader>();
            uint checksumOffset = optionalHeaderOffset + 0x40;
            if (checksumOffset + 4 <= optionalHeaderOffset + ntHeaders.FileHeader.SizeOfOptionalHeader &&
                checksumOffset + 4 <= (uint)output.Length)
            {
                Array.Copy(new byte[4], 0, output, (int)checksumOffset, 4);
            }

            return output;
        }

        public static byte[] UnpackPE(byte[] packedPeData)
        {
            return UnpackPE(packedPeData, DEFAULT_MAX_BLOCK_SIZE, DEFAULT_MAX_IMAGE_SIZE);
        }

        public static byte[] UnpackPE(byte[] packedPeData, uint maxBlockSize, uint maxImageSize)
        {
            if (packedPeData == null || packedPeData.Length == 0)
            {
                throw new Exception("Packed PE data is null or empty.");
            }
            if (maxBlockSize == 0)
            {
                throw new Exception("max_block_size must be positive");
            }
            if (maxImageSize == 0)
            {
                throw new Exception("max_image_size must be positive");
            }

            var dosHeader = ReadStruct<ImageDosHeader>(packedPeData, 0);
            if (dosHeader.e_magic != IMAGE_DOS_SIGNATURE)
            {
                throw new Exception("Invalid DOS signature");
            }

            if (dosHeader.e_lfanew + Marshal.SizeOf<ImageNtHeaders32>() > packedPeData.Length)
            {
                throw new Exception("NT headers offset out of bounds.");
            }

            var ntHeaders = ReadStruct<ImageNtHeaders32>(packedPeData, (int)dosHeader.e_lfanew);
            if (ntHeaders.Signature != IMAGE_NT_SIGNATURE)
            {
                throw new Exception("Invalid NT signature");
            }

            uint sizeOfImage = ntHeaders.OptionalHeader.SizeOfImage;
            uint sizeOfHeaders = ntHeaders.OptionalHeader.SizeOfHeaders;

            if (sizeOfImage == 0)
            {
                throw new Exception("PE SizeOfImage is zero");
            }
            if (sizeOfImage > maxImageSize)
            {
                throw new Exception(
                    $"PE SizeOfImage 0x{sizeOfImage:x} exceeds the " +
                    $"0x{maxImageSize:x}-byte limit");
            }
            if (sizeOfHeaders > packedPeData.Length || sizeOfHeaders > sizeOfImage)
            {
                throw new Exception("Invalid SizeOfHeaders.");
            }

            var sections = ReadSectionHeaders(packedPeData, ntHeaders);

            var packedSections = new List<ImageSectionHeader>();
            var expectedDestinations = new List<uint>();
            for (int i = 0; i < ntHeaders.FileHeader.NumberOfSections; i++)
            {
                if (IsPackedSection(sections[i]))
                {
                    packedSections.Add(sections[i]);
                    expectedDestinations.Add(sections[i].VirtualAddress);
                }
            }

            var table = FindPackerTable(
                packedPeData, ntHeaders, sections, expectedDestinations, maxBlockSize);
            DescribeTable(table, packedSections);

            return BuildUnpackedImage(
                packedPeData, dosHeader, ntHeaders, sections, packedSections,
                table, sizeOfImage, sizeOfHeaders);
        }

        public static uint ParseSize(string value)
        {
            if (string.IsNullOrWhiteSpace(value))
            {
                throw new Exception("empty size value");
            }

            value = value.Trim();
            if (value.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
            {
                return Convert.ToUInt32(value.Substring(2), 16);
            }
            return uint.Parse(value);
        }

        public static void Main(string[] args)
        {
            if (args.Length < 2)
            {
                Console.WriteLine($"Usage: {System.Reflection.Assembly.GetExecutingAssembly().GetName().Name} <packed_file> <unpacked_file> [--max-block-size N] [--max-image-size N]");
                return;
            }

            string packedFilepath = args[0];
            string unpackedFilepath = args[1];

            uint maxBlockSize = DEFAULT_MAX_BLOCK_SIZE;
            uint maxImageSize = DEFAULT_MAX_IMAGE_SIZE;
            for (int i = 2; i < args.Length; i++)
            {
                if (args[i] == "--max-block-size" && i + 1 < args.Length)
                {
                    maxBlockSize = ParseSize(args[++i]);
                }
                else if (args[i] == "--max-image-size" && i + 1 < args.Length)
                {
                    maxImageSize = ParseSize(args[++i]);
                }
            }

            try
            {
                if (!File.Exists(packedFilepath))
                {
                    Console.WriteLine($"Error: Packed file not found: {packedFilepath}");
                    return;
                }

                byte[] packedData = File.ReadAllBytes(packedFilepath);
                if (packedData.Length == 0)
                {
                    Console.WriteLine("Packed file is empty.");
                    return;
                }

                Console.WriteLine($"Packed file loaded: {packedFilepath}, Size: {packedData.Length} bytes");

                Console.WriteLine("Unpacking...");
                byte[] unpackedData = UnpackPE(packedData, maxBlockSize, maxImageSize);

                if (unpackedData.Length > 0)
                {
                    Console.WriteLine($"Unpacker function finished. Unpacked size: {unpackedData.Length} bytes");
                    File.WriteAllBytes(unpackedFilepath, unpackedData);
                    Console.WriteLine($"Unpacked data written to: {unpackedFilepath}");
                }
                else
                {
                    Console.WriteLine("Unpacker function failed or produced empty output.");
                }
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Exception during Unpacking: {ex.Message}");
            }
        }
    }
}