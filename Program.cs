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
                if (rva >= currentSection.VirtualAddress &&
                    rva < currentSection.VirtualAddress + currentSection.VirtualSize)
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

        public static byte[] FindPattern(byte[] data, byte[] pattern)
        {
            if (pattern.Length == 0 || data.Length < pattern.Length) return null;

            for (int i = 0; i <= data.Length - pattern.Length; i++)
            {
                bool match = true;
                for (int j = 0; j < pattern.Length; j++)
                {
                    if (pattern[j] != 0xFF && data[i + j] != pattern[j]) // 0xFF as wildcard
                    {
                        match = false;
                        break;
                    }
                }
                if (match)
                {
                    byte[] result = new byte[data.Length - i];
                    Array.Copy(data, i, result, 0, result.Length);
                    return result;
                }
            }
            return null;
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

        public static byte[] UnpackPE(byte[] packedPeData)
        {
            if (packedPeData == null || packedPeData.Length == 0)
            {
                throw new Exception("Packed PE data is null or empty.");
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
            ushort numSections = ntHeaders.FileHeader.NumberOfSections;

            if (sizeOfHeaders > packedPeData.Length || sizeOfHeaders > sizeOfImage)
            {
                throw new Exception("Invalid SizeOfHeaders.");
            }

            byte[] unpackedImage = new byte[sizeOfImage];

            // Copy PE headers
            Array.Copy(packedPeData, 0, unpackedImage, 0, (int)sizeOfHeaders);

            var sections = ReadSectionHeaders(packedPeData, ntHeaders);

            // Collect RVA patterns to find PACKER_INFO array
            var rvaPatterns = new List<ulong>();
            for (int i = 0; i < numSections; i++)
            {
                bool condition1 = (sections[i].SizeOfRawData == 0);
                bool condition2 = (sections[i].PointerToRawData == 0);
                bool condition3 = (sections[i].Characteristics & IMAGE_SCN_CNT_UNINITIALIZED_DATA) == 0;

                if (condition1 && condition2 && condition3)
                {
                    rvaPatterns.Add(((ulong)sections[i].VirtualAddress << 32) | 0xFFFFFFFFUL);
                }
            }

            byte[] matchInPackedPe = null;
            if (rvaPatterns.Count > 0)
            {
                byte[] rvaPatternBytes = new byte[rvaPatterns.Count * 8];
                for (int i = 0; i < rvaPatterns.Count; i++)
                {
                    byte[] ulongBytes = BitConverter.GetBytes(rvaPatterns[i]);
                    Array.Copy(ulongBytes, 0, rvaPatternBytes, i * 8, 8);
                }
                matchInPackedPe = FindPattern(packedPeData, rvaPatternBytes);
            }

            PackerInfo[] packerInfoArray = null;
            int numPackerEntries = 0;

            if (matchInPackedPe != null)
            {
                int patternOffset = packedPeData.Length - matchInPackedPe.Length;
                if (patternOffset < Marshal.SizeOf<PackerInfo>())
                {
                    throw new Exception("Located RVA pattern is too close to the beginning of the file to precede PACKER_INFO[0].");
                }

                int packerInfoOffset = patternOffset - Marshal.SizeOf<PackerInfo>();
                numPackerEntries = rvaPatterns.Count;

                if (numPackerEntries > 0)
                {
                    int endOfPackerInfoArray = packerInfoOffset + numPackerEntries * Marshal.SizeOf<PackerInfo>();
                    if (endOfPackerInfoArray > packedPeData.Length || packerInfoOffset < 0)
                    {
                        throw new Exception("Located PACKER_INFO array extends beyond packed PE buffer or has invalid start.");
                    }

                    packerInfoArray = new PackerInfo[numPackerEntries + 1]; // +1 for props entry
                    for (int i = 0; i <= numPackerEntries; i++)
                    {
                        packerInfoArray[i] = ReadStruct<PackerInfo>(packedPeData, packerInfoOffset + i * Marshal.SizeOf<PackerInfo>());
                    }
                }
            }
            else if (rvaPatterns.Count > 0)
            {
                throw new Exception("RVA pattern sequence for PACKER_INFO not found in packed PE, but patterns were expected.");
            }
            else
            {
                Console.WriteLine("Warning: RVA pattern array is empty. No PACKER_INFO entries to process for LZMA.");
            }

            // Copy section data and update section headers in the unpacked image
            var unpackedNtHeaders = ReadStruct<ImageNtHeaders32>(unpackedImage, (int)dosHeader.e_lfanew);
            var unpackedSections = ReadSectionHeaders(unpackedImage, unpackedNtHeaders);

            for (int i = 0; i < numSections; i++)
            {
                var originalSh = sections[i];
                var unpackedSh = originalSh; // Copy original section header

                if (originalSh.PointerToRawData != 0 && originalSh.SizeOfRawData > 0)
                {
                    if (originalSh.PointerToRawData + originalSh.SizeOfRawData <= packedPeData.Length &&
                        originalSh.VirtualAddress + originalSh.SizeOfRawData <= sizeOfImage)
                    {
                        Array.Copy(packedPeData, (int)originalSh.PointerToRawData,
                                  unpackedImage, (int)originalSh.VirtualAddress,
                                  (int)originalSh.SizeOfRawData);
                    }
                    else
                    {
                        string sectionName = Encoding.ASCII.GetString(originalSh.Name).TrimEnd('\0');
                        Console.WriteLine($"Warning: Section {sectionName} data out of bounds. RawOffset={ToHexString(originalSh.PointerToRawData)}, RawSize={ToHexString(originalSh.SizeOfRawData)}, VA={ToHexString(originalSh.VirtualAddress)}. Skipping copy.");
                    }
                }

                // Update PointerToRawData and SizeOfRawData for the unpacked file
                unpackedSh.PointerToRawData = originalSh.VirtualAddress;
                if (unpackedSh.VirtualSize > 0)
                {
                    unpackedSh.SizeOfRawData = unpackedSh.VirtualSize;
                }
                else
                {
                    unpackedSh.SizeOfRawData = originalSh.SizeOfRawData;
                }

                // Write updated section header back
                int sectionHeaderOffset = (int)dosHeader.e_lfanew + Marshal.SizeOf<uint>() + Marshal.SizeOf<ImageFileHeader>() + ntHeaders.FileHeader.SizeOfOptionalHeader + i * Marshal.SizeOf<ImageSectionHeader>();
                WriteStruct(unpackedImage, sectionHeaderOffset, unpackedSh);
            }

            if (packerInfoArray != null && numPackerEntries > 0)
            {
                // Get LZMA properties from the first PACKER_INFO entry
                var propsInfo = packerInfoArray[0];
                uint propsRawOffset = RVAtoRawOffset(propsInfo.Src, ntHeaders, packedPeData, "LZMA Props");

                byte[] lzmaPropsData = new byte[propsInfo.Dst];
                Array.Copy(packedPeData, (int)propsRawOffset, lzmaPropsData, 0, (int)propsInfo.Dst);

                if (propsInfo.Dst != LZMA_PROPERTIES_SIZE)
                {
                    Console.WriteLine($"Warning: PACKER_INFO[0].Dst (LZMA props size) is {propsInfo.Dst}. Standard is {LZMA_PROPERTIES_SIZE}. Using provided size.");
                }

                var decoder = new SevenZip.Compression.LZMA.Decoder();
                decoder.SetDecoderProperties(lzmaPropsData);

                for (int blockIdx = 1; blockIdx <= numPackerEntries; blockIdx++)
                {
                    var currentBlockInfo = packerInfoArray[blockIdx];

                    uint compressedDataRva = currentBlockInfo.Src;
                    uint uncompressedTargetRva = currentBlockInfo.Dst;

                    string contextStr = $"Block {blockIdx} Compressed Data";
                    uint compressedBlockRawOffset = RVAtoRawOffset(compressedDataRva, ntHeaders, packedPeData, contextStr);

                    if (uncompressedTargetRva >= sizeOfImage)
                    {
                        throw new Exception($"Block {blockIdx}: PACKER_INFO.Dst (uncompressed target RVA {ToHexString(uncompressedTargetRva)}) is out of image bounds ({ToHexString(sizeOfImage)}).");
                    }

                    var compressedStream = new MemoryStream(packedPeData, (int)compressedBlockRawOffset, packedPeData.Length - (int)compressedBlockRawOffset);
                    var outputStream = new MemoryStream();

                    try
                    {
                        decoder.Code(compressedStream, outputStream, -1, -1, null);
                        byte[] decompressedData = outputStream.ToArray();

                        if (uncompressedTargetRva + decompressedData.Length > sizeOfImage)
                        {
                            throw new Exception($"Block {blockIdx}: Decompressed data would exceed image bounds.");
                        }

                        Array.Copy(decompressedData, 0, unpackedImage, (int)uncompressedTargetRva, decompressedData.Length);
                    }
                    catch (Exception ex)
                    {
                        throw new Exception($"LZMA decode failed for block {blockIdx} (SrcRVA {ToHexString(compressedDataRva)} -> Raw {ToHexString(compressedBlockRawOffset)}, DstRVA {ToHexString(uncompressedTargetRva)}): {ex.Message}");
                    }
                    finally
                    {
                        compressedStream?.Dispose();
                        outputStream?.Dispose();
                    }
                }
            }

            return unpackedImage;
        }

        public static void Main(string[] args)
        {
            if (args.Length < 2)
            {
                Console.WriteLine($"Usage: {System.Reflection.Assembly.GetExecutingAssembly().GetName().Name} <packed_file> <unpacked_file>");
                return;
            }

            string packedFilepath = args[0];
            string unpackedFilepath = args[1];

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
                byte[] unpackedData = UnpackPE(packedData);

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