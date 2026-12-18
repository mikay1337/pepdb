#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <type_traits>
#include <utility>
#include <vector>

#if defined(_WIN32) && defined(PEVIEW_SHARED)
#  if defined(PEVIEW_BUILDING)
#    define PEVIEW_API __declspec(dllexport)
#  else
#    define PEVIEW_API __declspec(dllimport)
#  endif
#elif defined(__GNUC__) && defined(PEVIEW_SHARED)
#  define PEVIEW_API __attribute__((visibility("default")))
#else
#  define PEVIEW_API
#endif

namespace Pe
{

  // -----------------------------------------------------------------------
  // Primitive aliases
  // -----------------------------------------------------------------------

  using Rva = uint32_t;
  using Ordinal = uint16_t;

  // -----------------------------------------------------------------------
  // DOS header
  // -----------------------------------------------------------------------

  struct ImageDosHeader
  {
    uint16_t e_magic;
    uint16_t e_cblp;
    uint16_t e_cp;
    uint16_t e_crlc;
    uint16_t e_cparhdr;
    uint16_t e_minalloc;
    uint16_t e_maxalloc;
    uint16_t e_ss;
    uint16_t e_sp;
    uint16_t e_csum;
    uint16_t e_ip;
    uint16_t e_cs;
    uint16_t e_lfarlc;
    uint16_t e_ovno;
    uint16_t e_res[4];
    uint16_t e_oemid;
    uint16_t e_oeminfo;
    uint16_t e_res2[10];
    int32_t e_lfanew;
  };

  // -----------------------------------------------------------------------
  // File header
  // -----------------------------------------------------------------------

  struct ImageFileHeader
  {
    uint16_t Machine;
    uint16_t NumberOfSections;
    uint32_t TimeDateStamp;
    uint32_t PointerToSymbolTable;
    uint32_t NumberOfSymbols;
    uint16_t SizeOfOptionalHeader;
    uint16_t Characteristics;
  };

  // -----------------------------------------------------------------------
  // Data directory
  // -----------------------------------------------------------------------

  struct ImageDataDirectory
  {
    uint32_t VirtualAddress;
    uint32_t Size;
  };

  static constexpr uint32_t K_IMAGE_NUMBEROF_DIRECTORY_ENTRIES = 16;

  // Directory entry indices
  static constexpr uint32_t K_IMAGE_DIRECTORY_ENTRY_EXPORT = 0;
  static constexpr uint32_t K_IMAGE_DIRECTORY_ENTRY_IMPORT = 1;
  static constexpr uint32_t K_IMAGE_DIRECTORY_ENTRY_RESOURCE = 2;
  static constexpr uint32_t K_IMAGE_DIRECTORY_ENTRY_EXCEPTION = 3;
  static constexpr uint32_t K_IMAGE_DIRECTORY_ENTRY_SECURITY = 4;
  static constexpr uint32_t K_IMAGE_DIRECTORY_ENTRY_BASERELOC = 5;
  static constexpr uint32_t K_IMAGE_DIRECTORY_ENTRY_DEBUG = 6;
  static constexpr uint32_t K_IMAGE_DIRECTORY_ENTRY_TLS = 9;
  static constexpr uint32_t K_IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG = 10;
  static constexpr uint32_t K_IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT = 11;
  static constexpr uint32_t K_IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT = 13;

  enum class ImageDirtectoryEntry
  {
    Export = 0,
    Import = 1,
    Resource = 2,
    Exception = 3,
    Security = 4,
    BaseReloc = 5,
    Debug = 6,
    Tls = 9,
    BoundImport = 11,
    DelayImport = 13,
    Max = 16,
  };

  // -----------------------------------------------------------------------
  // Optional headers
  // -----------------------------------------------------------------------

  struct ImageOptionalHeader32
  {
    uint16_t Magic;
    uint8_t MajorLinkerVersion;
    uint8_t MinorLinkerVersion;
    uint32_t SizeOfCode;
    uint32_t SizeOfInitializedData;
    uint32_t SizeOfUninitializedData;
    uint32_t AddressOfEntryPoint;
    uint32_t BaseOfCode;
    uint32_t BaseOfData;
    uint32_t ImageBase;
    uint32_t SectionAlignment;
    uint32_t FileAlignment;
    uint16_t MajorOperatingSystemVersion;
    uint16_t MinorOperatingSystemVersion;
    uint16_t MajorImageVersion;
    uint16_t MinorImageVersion;
    uint16_t MajorSubsystemVersion;
    uint16_t MinorSubsystemVersion;
    uint32_t Win32VersionValue;
    uint32_t SizeOfImage;
    uint32_t SizeOfHeaders;
    uint32_t CheckSum;
    uint16_t Subsystem;
    uint16_t DllCharacteristics;
    uint32_t SizeOfStackReserve;
    uint32_t SizeOfStackCommit;
    uint32_t SizeOfHeapReserve;
    uint32_t SizeOfHeapCommit;
    uint32_t LoaderFlags;
    uint32_t NumberOfRvaAndSizes;
    ImageDataDirectory DataDirectory[K_IMAGE_NUMBEROF_DIRECTORY_ENTRIES];
  };

  struct ImageOptionalHeader64
  {
    uint16_t Magic;
    uint8_t MajorLinkerVersion;
    uint8_t MinorLinkerVersion;
    uint32_t SizeOfCode;
    uint32_t SizeOfInitializedData;
    uint32_t SizeOfUninitializedData;
    uint32_t AddressOfEntryPoint;
    uint32_t BaseOfCode;
    uint64_t ImageBase;
    uint32_t SectionAlignment;
    uint32_t FileAlignment;
    uint16_t MajorOperatingSystemVersion;
    uint16_t MinorOperatingSystemVersion;
    uint16_t MajorImageVersion;
    uint16_t MinorImageVersion;
    uint16_t MajorSubsystemVersion;
    uint16_t MinorSubsystemVersion;
    uint32_t Win32VersionValue;
    uint32_t SizeOfImage;
    uint32_t SizeOfHeaders;
    uint32_t CheckSum;
    uint16_t Subsystem;
    uint16_t DllCharacteristics;
    uint64_t SizeOfStackReserve;
    uint64_t SizeOfStackCommit;
    uint64_t SizeOfHeapReserve;
    uint64_t SizeOfHeapCommit;
    uint32_t LoaderFlags;
    uint32_t NumberOfRvaAndSizes;
    ImageDataDirectory DataDirectory[K_IMAGE_NUMBEROF_DIRECTORY_ENTRIES];
  };

  // -----------------------------------------------------------------------
  // NT headers
  // -----------------------------------------------------------------------

  struct ImageNtHeaders32
  {
    uint32_t Signature;
    ImageFileHeader FileHeader;
    ImageOptionalHeader32 OptionalHeader;
  };

  struct ImageNtHeaders64
  {
    uint32_t Signature;
    ImageFileHeader FileHeader;
    ImageOptionalHeader64 OptionalHeader;
  };

  // -----------------------------------------------------------------------
  // Section header
  // -----------------------------------------------------------------------

  static constexpr uint32_t kImageSizeOfShortName = 8;

  struct ImageSectionHeader
  {
    char Name[kImageSizeOfShortName];
    union
    {
      uint32_t PhysicalAddress;
      uint32_t VirtualSize;
    } Misc;
    uint32_t VirtualAddress;
    uint32_t SizeOfRawData;
    uint32_t PointerToRawData;
    uint32_t PointerToRelocations;
    uint32_t PointerToLinenumbers;
    uint16_t NumberOfRelocations;
    uint16_t NumberOfLinenumbers;
    uint32_t Characteristics;
  };

  // K_IMAGE_FIRST_SECTION equivalent (inline free function)
  inline const ImageSectionHeader* imageFirstSection(const ImageNtHeaders32* ntHdr) noexcept
  {
    return reinterpret_cast<const ImageSectionHeader*>(
        reinterpret_cast<const uint8_t*>(&ntHdr->OptionalHeader) + ntHdr->FileHeader.SizeOfOptionalHeader);
  }

  inline const ImageSectionHeader* imageFirstSection(const ImageNtHeaders64* ntHdr) noexcept
  {
    return reinterpret_cast<const ImageSectionHeader*>(
        reinterpret_cast<const uint8_t*>(&ntHdr->OptionalHeader) + ntHdr->FileHeader.SizeOfOptionalHeader);
  }

  // -----------------------------------------------------------------------
  // Import descriptors
  // -----------------------------------------------------------------------

  struct ImageImportDescriptor
  {
    union
    {
      uint32_t Characteristics;
      uint32_t OriginalFirstThunk;
    };
    uint32_t TimeDateStamp;
    uint32_t ForwarderChain;
    uint32_t Name;
    uint32_t FirstThunk;
  };

  struct ImageImportByName
  {
    uint16_t Hint;
    char Name[1];
  };

  struct ImageThunkData32
  {
    union
    {
      uint32_t ForwarderString;
      uint32_t Function;
      uint32_t Ordinal;
      uint32_t AddressOfData;
    } u1;
  };

  struct ImageThunkData64
  {
    union
    {
      uint64_t ForwarderString;
      uint64_t Function;
      uint64_t Ordinal;
      uint64_t AddressOfData;
    } u1;
  };

  // -----------------------------------------------------------------------
  // Delay-load descriptor
  // -----------------------------------------------------------------------

  struct ImageDelayloadDescriptor
  {
    union
    {
      uint32_t AllAttributes;
      struct
      {
        uint32_t RvaBased : 1;
        uint32_t ReservedAttributes : 31;
      } Bits;
    } Attributes;

    uint32_t DllNameRVA;
    uint32_t ModuleHandleRVA;
    uint32_t ImportAddressTableRVA;
    uint32_t ImportNameTableRVA;
    uint32_t BoundImportAddressTableRVA;
    uint32_t UnloadInformationTableRVA;
    uint32_t TimeDateStamp;
  };

  // -----------------------------------------------------------------------
  // Bound import descriptors
  // -----------------------------------------------------------------------

  struct ImageBoundImportDescriptor
  {
    uint32_t TimeDateStamp;
    uint16_t OffsetModuleName;
    uint16_t NumberOfModuleForwarderRefs;
  };

  struct ImageBoundForwarderRef
  {
    uint32_t TimeDateStamp;
    uint16_t OffsetModuleName;
    uint16_t Reserved;
  };

  // -----------------------------------------------------------------------
  // Export directory
  // -----------------------------------------------------------------------

  struct ImageExportDirectory
  {
    uint32_t Characteristics;
    uint32_t TimeDateStamp;
    uint16_t MajorVersion;
    uint16_t MinorVersion;
    uint32_t Name;
    uint32_t Base;
    uint32_t NumberOfFunctions;
    uint32_t NumberOfNames;
    uint32_t AddressOfFunctions;
    uint32_t AddressOfNames;
    uint32_t AddressOfNameOrdinals;
  };

  // -----------------------------------------------------------------------
  // Base relocation
  // -----------------------------------------------------------------------

  struct ImageBaseRelocation
  {
    uint32_t VirtualAddress;
    uint32_t SizeOfBlock;
  };

  // Relocation type constants
  static constexpr uint16_t K_IMAGE_REL_BASED_ABSOLUTE = 0;
  static constexpr uint16_t K_IMAGE_REL_BASED_HIGH = 1;
  static constexpr uint16_t K_IMAGE_REL_BASED_LOW = 2;
  static constexpr uint16_t K_IMAGE_REL_BASED_HIGHLOW = 3;
  static constexpr uint16_t K_IMAGE_REL_BASED_HIGHADJ = 4;
  static constexpr uint16_t K_IMAGE_REL_BASED_DIR64 = 10;

  // -----------------------------------------------------------------------
  // TLS directory
  // -----------------------------------------------------------------------

  using FnImageTlsCallback = void (*)(void* /*DllHandle*/, uint32_t /*Reason*/, void* /*Reserved*/);

  struct ImageTlsDirectory32
  {
    uint32_t StartAddressOfRawData;
    uint32_t EndAddressOfRawData;
    uint32_t AddressOfIndex;
    uint32_t AddressOfCallBacks;
    uint32_t SizeOfZeroFill;
    union
    {
      uint32_t Characteristics;
      struct
      {
        uint32_t Reserved0 : 20;
        uint32_t Alignment : 4;
        uint32_t Reserved1 : 8;
      } Bits;
    };
  };

  struct ImageTlsDirectory64
  {
    uint64_t StartAddressOfRawData;
    uint64_t EndAddressOfRawData;
    uint64_t AddressOfIndex;
    uint64_t AddressOfCallBacks;
    uint32_t SizeOfZeroFill;
    union
    {
      uint32_t Characteristics;
      struct
      {
        uint32_t Reserved0 : 20;
        uint32_t Alignment : 4;
        uint32_t Reserved1 : 8;
      } Bits;
    };
  };

  // -----------------------------------------------------------------------
  // Load Config directory
  // -----------------------------------------------------------------------

  struct ImageLoadConfigIntegrity
  {
    uint16_t Flags;    // Flags to indicate if CI information is available, etc.
    uint16_t Catalog;  // 0xFFFF means not available
    uint32_t CatalogOffset;
    uint32_t Reserved;  // Additional bitmask to be defined later
  };

  struct ImageLoadConfigDirectory32
  {
    uint32_t Size;
    uint32_t TimeDateStamp;
    uint16_t MajorVersion;
    uint16_t MinorVersion;
    uint32_t GlobalFlagsClear;
    uint32_t GlobalFlagsSet;
    uint32_t CriticalSectionDefaultTimeout;
    uint32_t DeCommitFreeBlockThreshold;
    uint32_t DeCommitTotalFreeThreshold;
    uint32_t LockPrefixTable;  // VA
    uint32_t MaximumAllocationSize;
    uint32_t VirtualMemoryThreshold;
    uint32_t ProcessHeapFlags;
    uint32_t ProcessAffinityMask;
    uint16_t CSDVersion;
    uint16_t DependentLoadFlags;
    uint32_t EditList;        // VA
    uint32_t SecurityCookie;  // VA
    uint32_t SEHandlerTable;  // VA
    uint32_t SEHandlerCount;
    uint32_t GuardCFCheckFunctionPointer;     // VA
    uint32_t GuardCFDispatchFunctionPointer;  // VA
    uint32_t GuardCFFunctionTable;            // VA
    uint32_t GuardCFFunctionCount;
    uint32_t GuardFlags;
    ImageLoadConfigIntegrity CodeIntegrity;
    uint32_t GuardAddressTakenIatEntryTable;  // VA
    uint32_t GuardAddressTakenIatEntryCount;
    uint32_t GuardLongJumpTargetTable;  // VA
    uint32_t GuardLongJumpTargetCount;
    uint32_t DynamicValueRelocTable;  // VA
    uint32_t CHPEMetadataPointer;
    uint32_t GuardRFFailureRoutine;                 // VA
    uint32_t GuardRFFailureRoutineFunctionPointer;  // VA
    uint32_t DynamicValueRelocTableOffset;
    uint16_t DynamicValueRelocTableSection;
    uint16_t Reserved2;
    uint32_t GuardRFVerifyStackPointerFunctionPointer;  // VA
    uint32_t HotPatchTableOffset;
    uint32_t Reserved3;
    uint32_t EnclaveConfigurationPointer;  // VA
    uint32_t VolatileMetadataPointer;      // VA
    uint32_t GuardEHContinuationTable;     // VA
    uint32_t GuardEHContinuationCount;
    uint32_t GuardXFGCheckFunctionPointer;          // VA
    uint32_t GuardXFGDispatchFunctionPointer;       // VA
    uint32_t GuardXFGTableDispatchFunctionPointer;  // VA
    uint32_t CastGuardOsDeterminedFailureMode;      // VA
    uint32_t GuardMemcpyFunctionPointer;            // VA
    uint32_t UmaFunctionPointers;                   // VA
  };

  struct ImageLoadConfigDirectory64
  {
    uint32_t Size;
    uint32_t TimeDateStamp;
    uint16_t MajorVersion;
    uint16_t MinorVersion;
    uint32_t GlobalFlagsClear;
    uint32_t GlobalFlagsSet;
    uint32_t CriticalSectionDefaultTimeout;
    uint64_t DeCommitFreeBlockThreshold;
    uint64_t DeCommitTotalFreeThreshold;
    uint64_t LockPrefixTable;  // VA
    uint64_t MaximumAllocationSize;
    uint64_t VirtualMemoryThreshold;
    uint64_t ProcessAffinityMask;
    uint32_t ProcessHeapFlags;
    uint16_t CSDVersion;
    uint16_t DependentLoadFlags;
    uint64_t EditList;        // VA
    uint64_t SecurityCookie;  // VA
    uint64_t SEHandlerTable;  // VA
    uint64_t SEHandlerCount;
    uint64_t GuardCFCheckFunctionPointer;     // VA
    uint64_t GuardCFDispatchFunctionPointer;  // VA
    uint64_t GuardCFFunctionTable;            // VA
    uint64_t GuardCFFunctionCount;
    uint32_t GuardFlags;
    ImageLoadConfigIntegrity CodeIntegrity;
    uint64_t GuardAddressTakenIatEntryTable;  // VA
    uint64_t GuardAddressTakenIatEntryCount;
    uint64_t GuardLongJumpTargetTable;  // VA
    uint64_t GuardLongJumpTargetCount;
    uint64_t DynamicValueRelocTable;                // VA
    uint64_t CHPEMetadataPointer;                   // VA
    uint64_t GuardRFFailureRoutine;                 // VA
    uint64_t GuardRFFailureRoutineFunctionPointer;  // VA
    uint32_t DynamicValueRelocTableOffset;
    uint16_t DynamicValueRelocTableSection;
    uint16_t Reserved2;
    uint64_t GuardRFVerifyStackPointerFunctionPointer;  // VA
    uint32_t HotPatchTableOffset;
    uint32_t Reserved3;
    uint64_t EnclaveConfigurationPointer;  // VA
    uint64_t VolatileMetadataPointer;      // VA
    uint64_t GuardEHContinuationTable;     // VA
    uint64_t GuardEHContinuationCount;
    uint64_t GuardXFGCheckFunctionPointer;          // VA
    uint64_t GuardXFGDispatchFunctionPointer;       // VA
    uint64_t GuardXFGTableDispatchFunctionPointer;  // VA
    uint64_t CastGuardOsDeterminedFailureMode;      // VA
    uint64_t GuardMemcpyFunctionPointer;            // VA
    uint64_t UmaFunctionPointers;                   // VA
  };

  // -----------------------------------------------------------------------
  // Debug directory
  // -----------------------------------------------------------------------

  static constexpr uint32_t K_IMAGE_DEBUG_TYPE_CODEVIEW = 2;

  struct ImageDebugDirectory
  {
    uint32_t Characteristics;
    uint32_t TimeDateStamp;
    uint16_t MajorVersion;
    uint16_t MinorVersion;
    uint32_t Type;
    uint32_t SizeOfData;
    uint32_t AddressOfRawData;
    uint32_t PointerToRawData;
  };

  // -----------------------------------------------------------------------
  // GUID (needed by CodeView PDB 7.0)
  // -----------------------------------------------------------------------

  struct PeGuid
  {
    uint32_t Data1;
    uint16_t Data2;
    uint16_t Data3;
    uint8_t Data4[8];
  };

  enum class Arch : uint8_t
  {
    Unknown,
    X32,
    X64,
    Native = (sizeof(size_t) == sizeof(uint32_t) ? X32 : X64),
    Inverse = (Native == X32 ? X64 : X32)
  };


  enum class ImgType : uint8_t
  {
    File,
    Module
  };

  enum class ImportType : std::uint8_t
  {
    Unknown,
    Name,
    Ordinal
  };

  enum class ExportType : std::uint8_t
  {
    Unknown,
    Exact,
    Forwarder
  };

  enum class RelocType : std::uint8_t
  {
    Unknown,
    Absolute,
    High,
    Low,
    Highlow,
    Highadj,
    Dir64
  };

  struct Reloc
  {
    unsigned short offsetInPage : 12;
    unsigned short rawType : 4;  // IMG_REL_BASED_***

    RelocType type() const noexcept
    {
      switch (rawType)
      {
        case K_IMAGE_REL_BASED_ABSOLUTE:
          return RelocType::Absolute;
        case K_IMAGE_REL_BASED_HIGH:
          return RelocType::High;
        case K_IMAGE_REL_BASED_LOW:
          return RelocType::Low;
        case K_IMAGE_REL_BASED_HIGHLOW:
          return RelocType::Highlow;
        case K_IMAGE_REL_BASED_HIGHADJ:
          return RelocType::Highadj;
        case K_IMAGE_REL_BASED_DIR64:
          return RelocType::Dir64;
        default:
          return RelocType::Unknown;
      }
    }
  };
  static_assert(sizeof(Reloc) == sizeof(unsigned short), "Invalid size of Reloc");

  struct GenericTypes
  {
    using DosHeader = ImageDosHeader;
    using ImgDataDir = ImageDataDirectory;
    using SecHeader = ImageSectionHeader;
    using ImgImportByName = ImageImportByName;
    using BoundForwarderRef = ImageBoundForwarderRef;
    using FnImageTlsCallback = ::Pe::FnImageTlsCallback;

    struct RuntimeFunction  // For x86 headers compatibility
    {
      unsigned int BeginAddress;
      unsigned int EndAddress;
      union
      {
        unsigned int UnwindInfoAddress;
        unsigned int UnwindData;
      } UnwindInfo;
    };

    union ExportAddressTableEntry
    {
      Rva address;
      Rva forwarderString;
    };

    struct RelocsTable
    {
      struct Header
      {
        Rva pageRva;
        unsigned int relocsSizeInBytes;
      } hdr;

      Reloc relocs[1];

      unsigned int count() const noexcept
      {
        return hdr.relocsSizeInBytes / sizeof(Reloc);
      }
    };
  };

  template <Arch arch>
  struct Types;

  template <>
  struct Types<Arch::X32> : public GenericTypes
  {
    using NtHeaders = ImageNtHeaders32;
    using OptHeader = ImageOptionalHeader32;
    using ImgThunkData = ImageThunkData32;
    union ImportAddressTableEntry
    {
      unsigned int raw;
      ImgThunkData thunk;
      struct
      {
        Rva hintNameRva : 31;
      } name;
      struct
      {
        unsigned int ord : 16;
      } ordinal;
      struct
      {
        unsigned int reserved : 31;
        unsigned int importByOrdinal : 1;
      } importType;

      bool valid() const noexcept
      {
        return raw != 0;
      }

      ImportType type() const noexcept
      {
        if (!valid())
        {
          return ImportType::Unknown;
        }
        return importType.importByOrdinal ? ImportType::Ordinal : ImportType::Name;
      }
    };
    static_assert(sizeof(ImportAddressTableEntry) == sizeof(unsigned int),
                  "Invalid size of ImportAddressTableEntry");
    using ImportLookupTableEntry = ImportAddressTableEntry;
    using ImportNameTableEntry = ImportAddressTableEntry;
    using TlsDir = ImageTlsDirectory32;
    using ConfigDir = ImageLoadConfigDirectory32;

    static constexpr auto k_magic = 0x010Bu;  // PE32
  };

  template <>
  struct Types<Arch::X64> : public GenericTypes
  {
    using NtHeaders = ImageNtHeaders64;
    using OptHeader = ImageOptionalHeader64;
    using ImgThunkData = ImageThunkData64;
    union ImportAddressTableEntry
    {
      unsigned long long raw;
      ImgThunkData thunk;
      struct
      {
        Rva hintNameRva : 31;
      } name;
      struct
      {
        unsigned long long ord : 16;
      } ordinal;
      struct
      {
        unsigned long long reserved : 63;
        unsigned long long importByOrdinal : 1;
      } importType;

      bool valid() const noexcept
      {
        return raw != 0;
      }

      ImportType type() const noexcept
      {
        if (!valid())
        {
          return ImportType::Unknown;
        }
        return importType.importByOrdinal ? ImportType::Ordinal : ImportType::Name;
      }
    };
    static_assert(sizeof(ImportAddressTableEntry) == sizeof(unsigned long long),
                  "Invalid size of ImportAddressTableEntry");
    using ImportLookupTableEntry = ImportAddressTableEntry;
    using ImportNameTableEntry = ImportAddressTableEntry;

    using TlsDir = ImageTlsDirectory64;
    using ConfigDir = ImageLoadConfigDirectory64;

    static constexpr auto k_magic = 0x020Bu;  // PE32+
  };

  template <typename DirType, unsigned int id>
  struct Dir
  {
    using Type = DirType;
    static constexpr auto k_id = id;
  };

  using DirImports = Dir<ImageImportDescriptor, K_IMAGE_DIRECTORY_ENTRY_IMPORT>;
  using DirDelayedImports = Dir<ImageDelayloadDescriptor, K_IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT>;
  using DirBoundImports = Dir<ImageBoundImportDescriptor, K_IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT>;
  using DirExports = Dir<ImageExportDirectory, K_IMAGE_DIRECTORY_ENTRY_EXPORT>;
  using DirRelocs = Dir<ImageBaseRelocation, K_IMAGE_DIRECTORY_ENTRY_BASERELOC>;
  using DirExceptions = Dir<GenericTypes::RuntimeFunction, K_IMAGE_DIRECTORY_ENTRY_EXCEPTION>;
  using DirDebug = Dir<ImageDebugDirectory, K_IMAGE_DIRECTORY_ENTRY_DEBUG>;

  template <Arch arch>
  using DirTls = Dir<typename Types<arch>::TlsDir, K_IMAGE_DIRECTORY_ENTRY_TLS>;
  
  template <Arch arch>
  using DirConfig = Dir<typename Types<arch>::ConfigDir, K_IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG>;

  template <typename Dir>
  struct DirectoryDescriptor
  {
    using DirInfo = Dir;

    const typename Dir::Type* ptr;
    unsigned long size;

    bool valid() const noexcept
    {
      return ptr && size;
    }

    bool empty() const noexcept
    {
      return !valid();
    }
  };

  using Sections = std::span<const typename GenericTypes::SecHeader>;
  template <Arch, ImgType>
  class Imports;
  template <Arch, ImgType>
  class DelayedImports;
  template <Arch, ImgType>
  class BoundImports;
  template <Arch, ImgType>
  class Exports;
  template <Arch, ImgType>
  class Relocs;
  template <Arch, ImgType>
  class Exceptions;
  template <Arch, ImgType>
  class Tls;
  template <Arch, ImgType>
  class Debug;

  namespace CodeView
  {
    union DebugInfo;
  }

  // Internal model helpers used by the header-only template views.
  namespace detail
  {
    struct Model;

    constexpr Arch resolveArch(const Arch arch) noexcept
    {
      switch (arch)
      {
        case Arch::Native:
          return (sizeof(void*) == 4) ? Arch::X32 : Arch::X64;
        case Arch::Inverse:
          return (sizeof(void*) == 4) ? Arch::X64 : Arch::X32;
        case Arch::Unknown:
          return Arch::Unknown;
        default:
          return arch;
      }
    }

    constexpr bool is64Arch(const Arch arch) noexcept
    {
      return arch == Arch::X64;
    }

    inline std::span<const std::uint8_t> asByteSpan(const std::span<const std::byte> data) noexcept
    {
      if (data.empty())
      {
        return {};
      }
      return std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(data.data()), data.size());
    }

    PEVIEW_API std::shared_ptr<const Model> createModel(std::span<const std::uint8_t> data, Arch arch,
                                                       ImgType itype) noexcept;
    PEVIEW_API Arch classifyArch(std::span<const std::uint8_t> data) noexcept;
    PEVIEW_API const ImageDosHeader* modelDos(const Model* model) noexcept;
    PEVIEW_API const ImageNtHeaders32* modelNt32(const Model* model) noexcept;
    PEVIEW_API const ImageNtHeaders64* modelNt64(const Model* model) noexcept;
    PEVIEW_API bool modelHeaderValid(const Model* model, bool want64) noexcept;
    PEVIEW_API const ImageSectionHeader* modelSections(const Model* model, std::size_t* count) noexcept;
    PEVIEW_API const std::uint8_t* modelImage(const Model* model, std::size_t* size) noexcept;
    PEVIEW_API const ImageDataDirectory* modelDirectory(const Model* model, unsigned int id) noexcept;
    PEVIEW_API const void* mapRva(const Model* model, Rva rva, std::size_t size, std::size_t align,
                                  bool module) noexcept;
    PEVIEW_API const void* mapOffset(const Model* model, std::size_t offset, std::size_t size,
                                     std::size_t align) noexcept;
    PEVIEW_API std::size_t rvaAvailable(const Model* model, Rva rva, bool module) noexcept;
    PEVIEW_API const char* cstringRva(const Model* model, Rva rva, bool module) noexcept;
    PEVIEW_API const ImageImportByName* importByName(const Model* model, Rva rva, bool module) noexcept;
    PEVIEW_API const CodeView::DebugInfo* findPdbDebugInfo(const Model* model) noexcept;
    PEVIEW_API const FnImageTlsCallback* tlsCallbacks(const Model* model) noexcept;
    PEVIEW_API std::size_t tlsCallbackCount(const Model* model) noexcept;
    PEVIEW_API const Rva* tlsCallbackRvas(const Model* model, std::size_t* count) noexcept;
  }  // namespace detail

  struct PeMagic
  {
    static constexpr std::uint16_t k_mz = 0x5A4Du;      // MZ
    static constexpr std::uint32_t k_pe = 0x00004550u;  // "PE\0\0"
  };

  template <Arch arch>
  class PeHeaders : public PeMagic
  {
   public:
    using ArchTypes = ::Pe::Types<detail::resolveArch(arch)>;
    using DosHeader = typename ArchTypes::DosHeader;
    using NtHeaders = typename ArchTypes::NtHeaders;
    using OptHeader = typename ArchTypes::OptHeader;

    static constexpr auto k_magic = ArchTypes::k_magic;

   private:
    std::shared_ptr<const detail::Model> m_model;

   public:
    PeHeaders() noexcept = default;
    explicit PeHeaders(std::span<const std::uint8_t> data) noexcept
        : m_model(detail::createModel(data, arch, ImgType::File))
    {
    }
    explicit PeHeaders(std::span<const std::byte> data) noexcept : PeHeaders(detail::asByteSpan(data)) {}
    PeHeaders(const std::uint8_t* data, std::size_t size) noexcept
        : PeHeaders(data ? std::span<const std::uint8_t>(data, size) : std::span<const std::uint8_t>{})
    {
    }
    explicit PeHeaders(std::shared_ptr<const detail::Model> model) noexcept : m_model(std::move(model)) {}

    const DosHeader* dos() const noexcept
    {
      return valid() ? detail::modelDos(m_model.get()) : nullptr;
    }

    const NtHeaders* nt() const noexcept
    {
      if (!valid())
      {
        return nullptr;
      }
      if constexpr (detail::resolveArch(arch) == Arch::X64)
      {
        return detail::modelNt64(m_model.get());
      }
      else if constexpr (detail::resolveArch(arch) == Arch::X32)
      {
        return detail::modelNt32(m_model.get());
      }
      else
      {
        return nullptr;
      }
    }

    const OptHeader* opt() const noexcept
    {
      const auto* const ntHdr = nt();
      return ntHdr ? &ntHdr->OptionalHeader : nullptr;
    }

    const void* mod() const noexcept
    {
      if (!valid())
      {
        return nullptr;
      }
      std::size_t size = 0;
      const auto* const image = detail::modelImage(m_model.get(), &size);
      return image ? static_cast<const void*>(image) : nullptr;
    }

    bool valid() const noexcept
    {
      return detail::resolveArch(arch) != Arch::Unknown && m_model &&
             detail::modelHeaderValid(m_model.get(), detail::resolveArch(arch) == Arch::X64);
    }
  };

  struct PeArch
  {
    static Arch classify(std::span<const std::uint8_t> data) noexcept { return detail::classifyArch(data); }

    static Arch classify(std::span<const std::byte> data) noexcept
    {
      return detail::classifyArch(detail::asByteSpan(data));
    }

    static Arch classify(const std::uint8_t* data, std::size_t size) noexcept
    {
      return data ? classify(std::span<const std::uint8_t>(data, size)) : Arch::Unknown;
    }
  };

  struct Align
  {
    template <typename Type>
    static constexpr Type alignDown(const Type value, const Type factor) noexcept
    {
      return value & ~(factor - 1);
    }

    template <typename Type>
    static constexpr Type alignUp(const Type value, const Type factor) noexcept
    {
      return value > 0 ? (alignDown<Type>(value - 1, factor) + factor) : Type{0};
    }
  };

  template <Arch arch, ImgType itype>
  class PeView
  {
   public:
    using ImgDataDir = typename GenericTypes::ImgDataDir;
    static constexpr Arch k_arch = detail::resolveArch(arch);
    using ArchTypes = ::Pe::Types<k_arch>;

   private:
    std::shared_ptr<const detail::Model> m_model;

   public:
    PeView() noexcept = default;
    PeView(std::span<const std::uint8_t> data) noexcept : m_model(detail::createModel(data, arch, itype)) {}
    PeView(std::span<const std::byte> data) noexcept : PeView(detail::asByteSpan(data)) {}
    PeView(const std::uint8_t* data, std::size_t size) noexcept
        : PeView(data ? std::span<const std::uint8_t>(data, size) : std::span<const std::uint8_t>{})
    {
    }
    PeView(const std::byte* data, std::size_t size) noexcept
        : PeView(reinterpret_cast<const std::uint8_t*>(data), size)
    {
    }
    PeView(const void* data, std::size_t size) noexcept
        : PeView(static_cast<const std::uint8_t*>(data), size)
    {
    }
    PeView(const PeView& other) noexcept = default;
    auto operator=(const PeView& other) noexcept -> PeView& = default;
    PeView(PeView&& other) noexcept = default;
    auto operator=(PeView&& other) noexcept -> PeView& = default;

    PeHeaders<arch> headers() const noexcept
    {
      return PeHeaders<arch>(m_model);
    }

    // Internal accessor used by the directory views below.
    const detail::Model* detailModel() const noexcept
    {
      return m_model.get();
    }

    template <typename Type>
    const Type* byRva(const Rva rva) const noexcept
    {
      const bool module = (itype == ImgType::Module);
      if constexpr (std::is_void_v<Type>)
      {
        return static_cast<const Type*>(detail::mapRva(detailModel(), rva, 1, 1, module));
      }
      else
      {
        return static_cast<const Type*>(detail::mapRva(detailModel(), rva, sizeof(Type), alignof(Type), module));
      }
    }

    template <typename Type>
    const Type* byOffset(const std::size_t offset) const noexcept
    {
      if constexpr (std::is_void_v<Type>)
      {
        return static_cast<const Type*>(detail::mapOffset(detailModel(), offset, 1, 1));
      }
      else
      {
        return static_cast<const Type*>(detail::mapOffset(detailModel(), offset, sizeof(Type), alignof(Type)));
      }
    }

    const ImgDataDir* directory(const unsigned int id) const noexcept
    {
      return valid() ? detail::modelDirectory(detailModel(), id) : nullptr;
    }

    template <typename DirType>
    DirectoryDescriptor<DirType> directory() const noexcept
    {
      const auto* const directoryHeader = directory(DirType::k_id);
      if (!directoryHeader || directoryHeader->Size == 0 || directoryHeader->VirtualAddress == 0)
      {
        return {};
      }

      const bool module = (itype == ImgType::Module);
      const auto align = alignof(typename DirType::Type);
      const auto* ptr = detail::mapRva(detailModel(), directoryHeader->VirtualAddress,
                                       sizeof(typename DirType::Type), align, module);
      if (!ptr)
      {
        return {};
      }
      const std::size_t available = detail::rvaAvailable(detailModel(), directoryHeader->VirtualAddress, module);
      const std::uint64_t capped = std::min<std::uint64_t>(directoryHeader->Size, available);
      if (capped == 0)
      {
        return {};
      }
      return DirectoryDescriptor<DirType>{static_cast<const typename DirType::Type*>(ptr),
                                          static_cast<unsigned long>(capped)};
    }

    unsigned long long imageBase() const noexcept
    {
      const auto* const optHdr = headers().opt();
      return optHdr ? static_cast<unsigned long long>(optHdr->ImageBase) : 0ull;
    }

    unsigned long imageSize() const noexcept
    {
      const auto* const optHdr = headers().opt();
      return optHdr ? static_cast<unsigned long>(optHdr->SizeOfImage) : 0ul;
    }

    unsigned long long entryPoint() const noexcept
    {
      const auto* const optHdr = headers().opt();
      return optHdr ? static_cast<unsigned long long>(optHdr->AddressOfEntryPoint) : 0ull;
    }

    bool valid() const noexcept
    {
      return headers().valid();
    }

    Sections sections() const noexcept;
    Imports<arch, itype> imports() const noexcept;
    DelayedImports<arch, itype> delayedImports() const noexcept;
    BoundImports<arch, itype> boundImports() const noexcept;
    Exports<arch, itype> exports() const noexcept;
    Relocs<arch, itype> relocs() const noexcept;
    Exceptions<arch, itype> exceptions() const noexcept;
    Tls<arch, itype> tls() const noexcept;
    Debug<arch, itype> debug() const noexcept;
  };

  template <Arch arch = Arch::Native>
  inline auto LoadFromFile(std::span<const std::uint8_t> data) noexcept -> std::optional<PeView<arch, ImgType::File>>
  {
    PeView<arch, ImgType::File> pe{data};
    return pe.valid() ? std::optional<PeView<arch, ImgType::File>>(std::move(pe)) : std::nullopt;
  }

  template <Arch arch = Arch::Native>
  inline auto LoadFromFile(std::span<const std::byte> data) noexcept -> std::optional<PeView<arch, ImgType::File>>
  {
    return LoadFromFile<arch>(detail::asByteSpan(data));
  }

  template <Arch arch = Arch::Native>
  inline auto LoadFromFile(const std::uint8_t* data, std::size_t size) noexcept
      -> std::optional<PeView<arch, ImgType::File>>
  {
    return LoadFromFile<arch>(data ? std::span<const std::uint8_t>(data, size) : std::span<const std::uint8_t>{});
  }

  template <Arch arch = Arch::Native>
  inline auto LoadFromModule(std::span<const std::uint8_t> data) noexcept
      -> std::optional<PeView<arch, ImgType::Module>>
  {
    PeView<arch, ImgType::Module> pe{data};
    return pe.valid() ? std::optional<PeView<arch, ImgType::Module>>(std::move(pe)) : std::nullopt;
  }

  template <Arch arch = Arch::Native>
  inline auto LoadFromModule(std::span<const std::byte> data) noexcept
      -> std::optional<PeView<arch, ImgType::Module>>
  {
    return LoadFromModule<arch>(detail::asByteSpan(data));
  }

  template <Arch arch = Arch::Native>
  inline auto LoadFromModule(const std::uint8_t* data, std::size_t size) noexcept
      -> std::optional<PeView<arch, ImgType::Module>>
  {
    return LoadFromModule<arch>(data ? std::span<const std::uint8_t>(data, size) : std::span<const std::uint8_t>{});
  }


  template <typename Object>
  class Iterator
  {
   public:
    struct TheEnd
    {
    };

   private:
    Object m_object;

   public:
    template <typename... Args>
    Iterator(Args&&... args) noexcept : m_object(std::forward<Args>(args)...)
    {
    }

    explicit Iterator(const Object& obj) noexcept : m_object(obj) {}

    bool operator==(const Iterator& it) const noexcept
    {
      return m_object == it.m_object;
    }

    bool operator==(TheEnd) const noexcept
    {
      return m_object == TheEnd{};
    }

    bool operator!=(const Iterator& it) const noexcept
    {
      return !operator==(it);
    }

    bool operator!=(TheEnd) const noexcept
    {
      return !operator==(TheEnd{});
    }

    Iterator& operator++() noexcept
    {
      ++m_object;
      return *this;
    }

    Iterator operator++(int) noexcept
    {
      const auto prev = *this;
      ++(*this);
      return prev;
    }

    const Object& operator*() const noexcept
    {
      return m_object;
    }

    Object& operator*() noexcept
    {
      return m_object;
    }

    const Object* operator->() const noexcept
    {
      return &m_object;
    }

    Object* operator->() noexcept
    {
      return &m_object;
    }
  };

  template <Arch arch, ImgType itype>
  class Imports
  {
   public:
    class ModuleEntry;

    class FunctionEntry
    {
     private:
      static constexpr unsigned int kMaxEntries = 65536u;
      const ModuleEntry& m_lib;
      unsigned int m_index;

     public:
      FunctionEntry(const ModuleEntry& lib, const unsigned int index) noexcept : m_lib(lib), m_index(index) {}

      const ModuleEntry& lib() const noexcept { return m_lib; }
      unsigned int index() const noexcept { return m_index; }

      const typename Types<detail::resolveArch(arch)>::ImportAddressTableEntry* importAddressTableEntry() const noexcept
      {
        return m_lib.importAddressTableEntryAt(m_index);
      }

      const typename Types<detail::resolveArch(arch)>::ImportLookupTableEntry* importLookupTableEntry() const noexcept
      {
        return m_lib.importLookupTableEntryAt(m_index);
      }

      bool valid() const noexcept
      {
        if (m_index >= kMaxEntries)
        {
          return false;
        }
        const auto* const entry = importLookupTableEntry();
        return entry && entry->valid();
      }

      ImportType type() const noexcept
      {
        if (m_index >= kMaxEntries)
        {
          return ImportType::Unknown;
        }
        const auto* const entry = importLookupTableEntry();
        return entry ? entry->type() : ImportType::Unknown;
      }

      const typename GenericTypes::ImgImportByName* name() const noexcept
      {
        if (type() != ImportType::Name)
        {
          return nullptr;
        }
        const auto* const entry = importLookupTableEntry();
        if (!entry)
        {
          return nullptr;
        }
        const Rva rva = entry->name.hintNameRva;
        return detail::importByName(m_lib.pe().detailModel(), rva, itype == ImgType::Module);
      }

      unsigned long long address() const noexcept
      {
        if constexpr (itype == ImgType::File)
        {
          if (!m_lib.bound())
          {
            return 0;
          }
        }
        const auto* const entry = importAddressTableEntry();
        return entry ? static_cast<unsigned long long>(entry->raw) : 0ull;
      }

      unsigned short ordinal() const noexcept
      {
        if (type() != ImportType::Ordinal)
        {
          return 0;
        }
        const auto* const entry = importLookupTableEntry();
        return entry ? static_cast<unsigned short>(entry->ordinal.ord) : 0;
      }

      bool operator==(const FunctionEntry& entry) const noexcept { return index() == entry.index(); }

      bool operator==(typename Iterator<FunctionEntry>::TheEnd) const noexcept { return !valid(); }

      FunctionEntry& operator++() noexcept
      {
        if (m_index != std::numeric_limits<unsigned int>::max())
        {
          ++m_index;
        }
        return *this;
      }
    };

    using FunctionIterator = Iterator<FunctionEntry>;

    class ModuleEntry
    {
     private:
      static constexpr unsigned int kMaxEntries = 65536u;
      const PeView<arch, itype>& m_pe;
      const typename DirImports::Type* m_descriptor;
      const typename DirImports::Type* m_end;

     public:
      ModuleEntry(const PeView<arch, itype>& pe, const typename DirImports::Type* const descriptor) noexcept
          : m_pe(pe), m_descriptor(descriptor), m_end(descriptor ? descriptor + 1 : nullptr)
      {
      }

      ModuleEntry(const PeView<arch, itype>& pe, const typename DirImports::Type* const descriptor,
                  const typename DirImports::Type* const end) noexcept
          : m_pe(pe), m_descriptor(descriptor), m_end(end)
      {
      }

      const PeView<arch, itype>& pe() const noexcept { return m_pe; }
      const typename DirImports::Type* descriptor() const noexcept { return m_descriptor; }

      bool valid() const noexcept
      {
        if (!m_descriptor || !m_end || m_descriptor >= m_end)
        {
          return false;
        }
        const auto* const d = m_descriptor;
        return d->FirstThunk != 0 && d->Name != 0;
      }

      const char* libName() const noexcept
      {
        if (!valid())
        {
          return nullptr;
        }
        return detail::cstringRva(m_pe.detailModel(), m_descriptor->Name, itype == ImgType::Module);
      }

      const typename Types<detail::resolveArch(arch)>::ImportAddressTableEntry* importAddressTable() const noexcept
      {
        if (!valid())
        {
          return nullptr;
        }
        return m_pe.template byRva<typename Types<detail::resolveArch(arch)>::ImportAddressTableEntry>(m_descriptor->FirstThunk);
      }

      const typename Types<detail::resolveArch(arch)>::ImportLookupTableEntry* importLookupTable() const noexcept
      {
        if (!valid())
        {
          return nullptr;
        }
        const Rva rva = m_descriptor->OriginalFirstThunk ? m_descriptor->OriginalFirstThunk : m_descriptor->FirstThunk;
        return m_pe.template byRva<typename Types<detail::resolveArch(arch)>::ImportLookupTableEntry>(rva);
      }

      const typename Types<detail::resolveArch(arch)>::ImportAddressTableEntry* importAddressTableEntryAt(
          const unsigned int index) const noexcept
      {
        if (!valid() || index >= kMaxEntries)
        {
          return nullptr;
        }
        const std::uint64_t rva = static_cast<std::uint64_t>(m_descriptor->FirstThunk) +
                                  static_cast<std::uint64_t>(index) *
                                      sizeof(typename Types<detail::resolveArch(arch)>::ImportAddressTableEntry);
        if (rva > std::numeric_limits<Rva>::max())
        {
          return nullptr;
        }
        return m_pe.template byRva<typename Types<detail::resolveArch(arch)>::ImportAddressTableEntry>(static_cast<Rva>(rva));
      }

      const typename Types<detail::resolveArch(arch)>::ImportLookupTableEntry* importLookupTableEntryAt(
          const unsigned int index) const noexcept
      {
        if (!valid() || index >= kMaxEntries)
        {
          return nullptr;
        }
        const Rva baseRva = m_descriptor->OriginalFirstThunk ? m_descriptor->OriginalFirstThunk : m_descriptor->FirstThunk;
        const std::uint64_t rva = static_cast<std::uint64_t>(baseRva) +
                                  static_cast<std::uint64_t>(index) *
                                      sizeof(typename Types<detail::resolveArch(arch)>::ImportLookupTableEntry);
        if (rva > std::numeric_limits<Rva>::max())
        {
          return nullptr;
        }
        return m_pe.template byRva<typename Types<detail::resolveArch(arch)>::ImportLookupTableEntry>(static_cast<Rva>(rva));
      }

      bool bound() const noexcept { return valid() && m_descriptor->TimeDateStamp != 0; }

      bool operator==(const ModuleEntry& entry) const noexcept { return descriptor() == entry.descriptor(); }

      bool operator==(typename Iterator<ModuleEntry>::TheEnd) const noexcept { return !valid(); }

      ModuleEntry& operator++() noexcept
      {
        if (m_descriptor && m_end && m_descriptor < m_end)
        {
          ++m_descriptor;
        }
        return *this;
      }

      FunctionIterator begin() const noexcept { return FunctionIterator(*this, 0); }
      typename FunctionIterator::TheEnd end() const noexcept { return {}; }
    };

    using ModuleIterator = Iterator<ModuleEntry>;

   private:
    const PeView<arch, itype>& m_pe;

   public:
    explicit Imports(const PeView<arch, itype>& pe) noexcept : m_pe(pe) {}

    const PeView<arch, itype>& pe() const noexcept { return m_pe; }

    DirectoryDescriptor<DirImports> descriptor() const noexcept { return m_pe.template directory<DirImports>(); }

    bool valid() const noexcept { return descriptor().valid(); }

    bool empty() const noexcept
    {
      const auto dir = descriptor();
      if (!dir.valid() || !dir.ptr || dir.size < sizeof(typename DirImports::Type))
      {
        return true;
      }
      const std::size_t count = dir.size / sizeof(typename DirImports::Type);
      if (count == 0)
      {
        return true;
      }
      return !ModuleEntry(m_pe, dir.ptr, dir.ptr + count).valid();
    }

    ModuleIterator begin() const noexcept
    {
      const auto dir = descriptor();
      if (!dir.valid() || !dir.ptr || dir.size < sizeof(typename DirImports::Type))
      {
        return ModuleIterator(ModuleEntry(m_pe, nullptr, nullptr));
      }
      constexpr std::size_t kMaxDescriptors = 4096u;
      const std::size_t count = std::min<std::size_t>(dir.size / sizeof(typename DirImports::Type), kMaxDescriptors);
      if (count == 0)
      {
        return ModuleIterator(ModuleEntry(m_pe, nullptr, nullptr));
      }
      return ModuleIterator(ModuleEntry(m_pe, dir.ptr, dir.ptr + count));
    }

    typename ModuleIterator::TheEnd end() const noexcept { return {}; }
  };

  template <Arch arch, ImgType itype>
  class DelayedImports
  {
   public:
    class ModuleEntry;

    class FunctionEntry
    {
     private:
      static constexpr unsigned int kMaxEntries = 65536u;
      const ModuleEntry& m_lib;
      unsigned int m_index;

     public:
      FunctionEntry(const ModuleEntry& lib, const unsigned int index) noexcept : m_lib(lib), m_index(index) {}

      const ModuleEntry& lib() const noexcept { return m_lib; }
      unsigned int index() const noexcept { return m_index; }

      const typename Types<detail::resolveArch(arch)>::ImportAddressTableEntry* importAddressTableEntry() const noexcept
      {
        return m_lib.importAddressTableEntryAt(m_index);
      }

      const typename Types<detail::resolveArch(arch)>::ImportNameTableEntry* importNameTableEntry() const noexcept
      {
        return m_lib.importNameTableEntryAt(m_index);
      }

      bool valid() const noexcept
      {
        if (m_index >= kMaxEntries)
        {
          return false;
        }
        const auto* const entry = importNameTableEntry();
        return entry && entry->valid();
      }

      ImportType type() const noexcept
      {
        if (m_index >= kMaxEntries)
        {
          return ImportType::Unknown;
        }
        const auto* const entry = importNameTableEntry();
        return entry ? entry->type() : ImportType::Unknown;
      }

      const typename GenericTypes::ImgImportByName* name() const noexcept
      {
        if (type() != ImportType::Name)
        {
          return nullptr;
        }
        const auto* const entry = importNameTableEntry();
        if (!entry)
        {
          return nullptr;
        }
        const Rva rva = entry->name.hintNameRva;
        return detail::importByName(m_lib.pe().detailModel(), rva, itype == ImgType::Module);
      }

      unsigned long long address() const noexcept
      {
        const auto* const entry = importAddressTableEntry();
        return entry ? static_cast<unsigned long long>(entry->raw) : 0ull;
      }

      unsigned int ordinal() const noexcept
      {
        if (type() != ImportType::Ordinal)
        {
          return 0;
        }
        const auto* const entry = importNameTableEntry();
        return entry ? static_cast<unsigned int>(entry->ordinal.ord) : 0;
      }

      bool operator==(const FunctionEntry& entry) const noexcept { return index() == entry.index(); }

      bool operator==(typename Iterator<FunctionEntry>::TheEnd) const noexcept { return !valid(); }

      FunctionEntry& operator++() noexcept
      {
        if (m_index != std::numeric_limits<unsigned int>::max())
        {
          ++m_index;
        }
        return *this;
      }
    };

    using FunctionIterator = Iterator<FunctionEntry>;

    class ModuleEntry
    {
     private:
      static constexpr unsigned int kMaxEntries = 65536u;
      const PeView<arch, itype>& m_pe;
      const typename DirDelayedImports::Type* m_descriptor;
      const typename DirDelayedImports::Type* m_end;

     public:
      ModuleEntry(const PeView<arch, itype>& pe, const typename DirDelayedImports::Type* const descriptor) noexcept
          : m_pe(pe), m_descriptor(descriptor), m_end(descriptor ? descriptor + 1 : nullptr)
      {
      }

      ModuleEntry(const PeView<arch, itype>& pe, const typename DirDelayedImports::Type* const descriptor,
                  const typename DirDelayedImports::Type* const end) noexcept
          : m_pe(pe), m_descriptor(descriptor), m_end(end)
      {
      }

      const PeView<arch, itype>& pe() const noexcept { return m_pe; }
      const typename DirDelayedImports::Type* descriptor() const noexcept { return m_descriptor; }

      bool valid() const noexcept
      {
        if (!m_descriptor || !m_end || m_descriptor >= m_end)
        {
          return false;
        }
        return m_descriptor->DllNameRVA != 0;
      }

      const char* moduleName() const noexcept
      {
        if (!valid())
        {
          return nullptr;
        }
        const Rva rva = resolveField(m_descriptor->DllNameRVA);
        return rva ? detail::cstringRva(m_pe.detailModel(), rva, itype == ImgType::Module) : nullptr;
      }

      const typename Types<detail::resolveArch(arch)>::ImportAddressTableEntry* importAddressTable() const noexcept
      {
        if (!valid())
        {
          return nullptr;
        }
        const Rva rva = resolveField(m_descriptor->ImportAddressTableRVA);
        return rva ? m_pe.template byRva<typename Types<detail::resolveArch(arch)>::ImportAddressTableEntry>(rva) : nullptr;
      }

      const typename Types<detail::resolveArch(arch)>::ImportNameTableEntry* importNameTable() const noexcept
      {
        if (!valid())
        {
          return nullptr;
        }
        const Rva rva = resolveField(m_descriptor->ImportNameTableRVA);
        return rva ? m_pe.template byRva<typename Types<detail::resolveArch(arch)>::ImportNameTableEntry>(rva) : nullptr;
      }

      const typename Types<detail::resolveArch(arch)>::ImportAddressTableEntry* importAddressTableEntryAt(
          const unsigned int index) const noexcept
      {
        if (!valid() || index >= kMaxEntries)
        {
          return nullptr;
        }
        const Rva baseRva = resolveField(m_descriptor->ImportAddressTableRVA);
        if (!baseRva)
        {
          return nullptr;
        }
        const std::uint64_t rva = static_cast<std::uint64_t>(baseRva) +
                                  static_cast<std::uint64_t>(index) *
                                      sizeof(typename Types<detail::resolveArch(arch)>::ImportAddressTableEntry);
        if (rva > std::numeric_limits<Rva>::max())
        {
          return nullptr;
        }
        return m_pe.template byRva<typename Types<detail::resolveArch(arch)>::ImportAddressTableEntry>(static_cast<Rva>(rva));
      }

      const typename Types<detail::resolveArch(arch)>::ImportNameTableEntry* importNameTableEntryAt(
          const unsigned int index) const noexcept
      {
        if (!valid() || index >= kMaxEntries)
        {
          return nullptr;
        }
        const Rva baseRva = resolveField(m_descriptor->ImportNameTableRVA);
        if (!baseRva)
        {
          return nullptr;
        }
        const std::uint64_t rva = static_cast<std::uint64_t>(baseRva) +
                                  static_cast<std::uint64_t>(index) *
                                      sizeof(typename Types<detail::resolveArch(arch)>::ImportNameTableEntry);
        if (rva > std::numeric_limits<Rva>::max())
        {
          return nullptr;
        }
        return m_pe.template byRva<typename Types<detail::resolveArch(arch)>::ImportNameTableEntry>(static_cast<Rva>(rva));
      }

      bool operator==(const ModuleEntry& entry) const noexcept { return descriptor() == entry.descriptor(); }

      bool operator==(typename Iterator<ModuleEntry>::TheEnd) const noexcept { return !valid(); }

      ModuleEntry& operator++() noexcept
      {
        if (m_descriptor && m_end && m_descriptor < m_end)
        {
          ++m_descriptor;
        }
        return *this;
      }

      FunctionIterator begin() const noexcept { return FunctionIterator(*this, 0); }
      typename FunctionIterator::TheEnd end() const noexcept { return {}; }

     private:
      Rva resolveField(const std::uint32_t field) const noexcept
      {
        if (field == 0)
        {
          return 0;
        }
        if ((m_descriptor->Attributes.AllAttributes & 1u) != 0)
        {
          return field;
        }
        const auto base = m_pe.imageBase();
        if (static_cast<std::uint64_t>(field) < base)
        {
          return 0;
        }
        const std::uint64_t rva = static_cast<std::uint64_t>(field) - base;
        return rva <= std::numeric_limits<Rva>::max() ? static_cast<Rva>(rva) : 0;
      }
    };

    using ModuleIterator = Iterator<ModuleEntry>;

   private:
    const PeView<arch, itype>& m_pe;

   public:
    explicit DelayedImports(const PeView<arch, itype>& pe) noexcept : m_pe(pe) {}

    const PeView<arch, itype>& pe() const noexcept { return m_pe; }

    DirectoryDescriptor<DirDelayedImports> descriptor() const noexcept
    {
      return m_pe.template directory<DirDelayedImports>();
    }

    bool valid() const noexcept { return descriptor().valid(); }

    bool empty() const noexcept
    {
      const auto dir = descriptor();
      if (!dir.valid() || !dir.ptr || dir.size < sizeof(typename DirDelayedImports::Type))
      {
        return true;
      }
      const std::size_t count = dir.size / sizeof(typename DirDelayedImports::Type);
      if (count == 0)
      {
        return true;
      }
      return !ModuleEntry(m_pe, dir.ptr, dir.ptr + count).valid();
    }

    ModuleIterator begin() const noexcept
    {
      const auto dir = descriptor();
      if (!dir.valid() || !dir.ptr || dir.size < sizeof(typename DirDelayedImports::Type))
      {
        return ModuleIterator(ModuleEntry(m_pe, nullptr, nullptr));
      }
      constexpr std::size_t kMaxDescriptors = 4096u;
      const std::size_t count = std::min<std::size_t>(dir.size / sizeof(typename DirDelayedImports::Type), kMaxDescriptors);
      if (count == 0)
      {
        return ModuleIterator(ModuleEntry(m_pe, nullptr, nullptr));
      }
      return ModuleIterator(ModuleEntry(m_pe, dir.ptr, dir.ptr + count));
    }

    typename ModuleIterator::TheEnd end() const noexcept { return {}; }
  };

  template <Arch arch, ImgType itype>
  class BoundImports
  {
   public:
    class ModuleEntry;

    class ForwarderEntry
    {
     private:
      const ModuleEntry& m_lib;
      unsigned int m_index;

     public:
      ForwarderEntry(const ModuleEntry& lib, const unsigned int index) noexcept : m_lib(lib), m_index(index) {}

      const ModuleEntry& lib() const noexcept { return m_lib; }
      unsigned int index() const noexcept { return m_index; }

      const typename GenericTypes::BoundForwarderRef* descriptor() const noexcept
      {
        if (m_index >= m_lib.forwardersCount())
        {
          return nullptr;
        }
        const auto* const fwd = m_lib.forwarders();
        return fwd ? &fwd[m_index] : nullptr;
      }

      bool valid() const noexcept
      {
        const auto* const d = descriptor();
        return d && d->OffsetModuleName != 0;
      }

      const char* libName() const noexcept
      {
        const auto* const d = descriptor();
        return d ? m_lib.resolveName(d->OffsetModuleName) : nullptr;
      }

      unsigned int timestamp() const noexcept
      {
        const auto* const d = descriptor();
        return d ? static_cast<unsigned int>(d->TimeDateStamp) : 0u;
      }

      bool operator==(const ForwarderEntry& entry) const noexcept { return index() == entry.index(); }

      bool operator==(typename Iterator<ForwarderEntry>::TheEnd) const noexcept { return !valid(); }

      ForwarderEntry& operator++() noexcept
      {
        if (m_index != std::numeric_limits<unsigned int>::max())
        {
          ++m_index;
        }
        return *this;
      }
    };

    using ForwarderIterator = Iterator<ForwarderEntry>;

    class ModuleEntry
    {
     private:
      static constexpr unsigned int kMaxForwarders = 4096u;
      const typename DirBoundImports::Type* m_directoryBase;
      const typename DirBoundImports::Type* m_descriptor;
      const unsigned char* m_end;

      static const unsigned char* asBytes(const void* p) noexcept
      {
        return reinterpret_cast<const unsigned char*>(p);
      }

     public:
      explicit ModuleEntry(const typename DirBoundImports::Type* const descriptor) noexcept
          : m_directoryBase(descriptor),
            m_descriptor(descriptor),
            m_end(descriptor ? asBytes(descriptor) + sizeof(typename DirBoundImports::Type) : nullptr)
      {
      }

      ModuleEntry(const typename DirBoundImports::Type* const directoryBase,
                  const typename DirBoundImports::Type* const descriptor, const unsigned char* const end) noexcept
          : m_directoryBase(directoryBase), m_descriptor(descriptor), m_end(end)
      {
      }

      const typename DirBoundImports::Type* directoryBase() const noexcept { return m_directoryBase; }

      const typename DirBoundImports::Type* descriptor() const noexcept { return m_descriptor; }

      bool valid() const noexcept
      {
        if (!m_directoryBase || !m_descriptor || !m_end)
        {
          return false;
        }
        const auto* const b = asBytes(m_descriptor);
        const auto* const base = asBytes(m_directoryBase);
        if (b < base || b >= m_end)
        {
          return false;
        }
        if (static_cast<std::size_t>(m_end - b) < sizeof(typename DirBoundImports::Type))
        {
          return false;
        }
        return m_descriptor->OffsetModuleName != 0;
      }

      bool empty() const noexcept { return !valid() || forwardersCount() == 0; }

      const char* libName() const noexcept
      {
        if (!valid())
        {
          return nullptr;
        }
        return resolveName(m_descriptor->OffsetModuleName);
      }

      const char* resolveName(const std::uint16_t offset) const noexcept
      {
        if (!m_directoryBase || !m_end || offset == 0)
        {
          return nullptr;
        }
        const auto* const base = asBytes(m_directoryBase);
        if (base >= m_end)
        {
          return nullptr;
        }
        const std::size_t size = static_cast<std::size_t>(m_end - base);
        if (offset >= size)
        {
          return nullptr;
        }
        const auto* const start = base + offset;
        const std::size_t limit = std::min<std::size_t>(size - offset, 4096u);
        for (std::size_t i = 0; i < limit; ++i)
        {
          if (start[i] == 0)
          {
            return reinterpret_cast<const char*>(start);
          }
        }
        return nullptr;
      }

      unsigned short forwardersCount() const noexcept
      {
        if (!valid())
        {
          return 0;
        }
        const auto* const b = asBytes(m_descriptor);
        const auto* const after = b + sizeof(typename DirBoundImports::Type);
        if (after > m_end)
        {
          return 0;
        }
        const std::size_t available = static_cast<std::size_t>(m_end - after) /
                                      sizeof(typename GenericTypes::BoundForwarderRef);
        const std::size_t raw = m_descriptor->NumberOfModuleForwarderRefs;
        const std::size_t count = raw < available ? raw : available;
        return static_cast<unsigned short>(count > kMaxForwarders ? kMaxForwarders : count);
      }

      const typename GenericTypes::BoundForwarderRef* forwarders() const noexcept
      {
        if (empty())
        {
          return nullptr;
        }
        const auto* const after = asBytes(m_descriptor) + sizeof(typename DirBoundImports::Type);
        if (after >= m_end || static_cast<std::size_t>(m_end - after) <
                                  sizeof(typename GenericTypes::BoundForwarderRef))
        {
          return nullptr;
        }
        return reinterpret_cast<const typename GenericTypes::BoundForwarderRef*>(after);
      }

      bool operator==(const ModuleEntry& entry) const noexcept { return descriptor() == entry.descriptor(); }

      bool operator==(typename Iterator<ModuleEntry>::TheEnd) const noexcept { return !valid(); }

      ModuleEntry& operator++() noexcept
      {
        if (!valid())
        {
          m_descriptor = nullptr;
          return *this;
        }
        const auto* const b = asBytes(m_descriptor);
        const auto* const after = b + sizeof(typename DirBoundImports::Type);
        const std::size_t raw = m_descriptor->NumberOfModuleForwarderRefs;
        if (after > m_end || raw > static_cast<std::size_t>(m_end - after) /
                                      sizeof(typename GenericTypes::BoundForwarderRef))
        {
          m_descriptor = nullptr;
          return *this;
        }
        const auto* const next = after + raw * sizeof(typename GenericTypes::BoundForwarderRef);
        if (next < m_end && static_cast<std::size_t>(m_end - next) >= sizeof(typename DirBoundImports::Type))
        {
          m_descriptor = reinterpret_cast<const typename DirBoundImports::Type*>(next);
        }
        else
        {
          m_descriptor = nullptr;
        }
        return *this;
      }

      ForwarderIterator begin() const noexcept { return ForwarderIterator(*this, 0); }
      ForwarderIterator end() const noexcept { return ForwarderIterator(*this, forwardersCount()); }
    };

    using ModuleIterator = Iterator<ModuleEntry>;

   private:
    const PeView<arch, itype>& m_pe;

   public:
    explicit BoundImports(const PeView<arch, itype>& pe) noexcept : m_pe(pe) {}

    const PeView<arch, itype>& pe() const noexcept { return m_pe; }

    DirectoryDescriptor<DirBoundImports> descriptor() const noexcept
    {
      return m_pe.template directory<DirBoundImports>();
    }

    bool valid() const noexcept
    {
      const auto dir = descriptor();
      return dir.valid() && dir.ptr && dir.size >= sizeof(typename DirBoundImports::Type) &&
             dir.ptr->OffsetModuleName != 0;
    }

    ModuleIterator begin() const noexcept
    {
      const auto dir = descriptor();
      if (!valid() || !dir.ptr || dir.size < sizeof(typename DirBoundImports::Type))
      {
        return ModuleIterator(ModuleEntry(nullptr, nullptr, nullptr));
      }
      const auto* const end = reinterpret_cast<const unsigned char*>(dir.ptr) + dir.size;
      return ModuleIterator(ModuleEntry(dir.ptr, dir.ptr, end));
    }

    typename ModuleIterator::TheEnd end() const noexcept { return {}; }
  };

  template <Arch arch, ImgType itype>
  class Exports
  {
   public:
    class FunctionEntry
    {
     private:
      const Exports& m_exports;
      unsigned int m_index;

     public:
      FunctionEntry(const Exports& exports, const unsigned int index) noexcept
          : m_exports(exports), m_index(index)
      {
      }

      unsigned int index() const noexcept { return m_index; }

      const typename GenericTypes::ExportAddressTableEntry* exportAddressTableEntry() const noexcept
      {
        if (!m_exports.valid() || m_index >= m_exports.count() || !m_exports.m_tables.exportAddressTable)
        {
          return nullptr;
        }
        return &m_exports.m_tables.exportAddressTable[m_index];
      }

      ExportType type() const noexcept
      {
        const auto* const entry = exportAddressTableEntry();
        if (!entry)
        {
          return ExportType::Unknown;
        }
        return m_exports.contains(entry->address) ? ExportType::Forwarder : ExportType::Exact;
      }

      bool hasName() const noexcept { return name() != nullptr; }

      const char* name() const noexcept
      {
        if (!valid())
        {
          return nullptr;
        }
        const Rva rva = m_exports.nameRvaAt(m_index);
        return rva ? detail::cstringRva(m_exports.pe().detailModel(), rva, itype == ImgType::Module) : nullptr;
      }

      unsigned int ordinal() const noexcept
      {
        return valid() ? (m_exports.ordinalBase() + m_index) : 0u;
      }

      const void* address() const noexcept
      {
        if (type() != ExportType::Exact)
        {
          return nullptr;
        }
        const auto* const entry = exportAddressTableEntry();
        if (!entry || entry->address == 0)
        {
          return nullptr;
        }
        return m_exports.pe().template byRva<void>(entry->address);
      }

      const char* forwarder() const noexcept
      {
        if (type() != ExportType::Forwarder)
        {
          return nullptr;
        }
        const auto* const entry = exportAddressTableEntry();
        if (!entry)
        {
          return nullptr;
        }
        return detail::cstringRva(m_exports.pe().detailModel(), entry->forwarderString, itype == ImgType::Module);
      }

      bool valid() const noexcept { return m_index < m_exports.count(); }

      bool operator==(const FunctionEntry& entry) const noexcept { return index() == entry.index(); }

      bool operator==(typename Iterator<FunctionEntry>::TheEnd) const noexcept { return !valid(); }

      FunctionEntry& operator++() noexcept
      {
        if (m_index != std::numeric_limits<unsigned int>::max())
        {
          ++m_index;
        }
        return *this;
      }
    };

    using FunctionIterator = Iterator<FunctionEntry>;

    struct Tables
    {
      const typename GenericTypes::ExportAddressTableEntry* exportAddressTable;
      const Rva* namePointerTable;
      const Ordinal* nameOrdinalTable;
    };

    class Export
    {
     private:
      const void* m_ptr;
      unsigned int m_ordinal;
      ExportType m_type;

     public:
      Export() noexcept : m_ptr(nullptr), m_ordinal(0), m_type(ExportType::Unknown) {}

      Export(const void* const addressOrForwarderName, const unsigned int ordinal,
             const ExportType type) noexcept
          : m_ptr(addressOrForwarderName), m_ordinal(ordinal), m_type(type)
      {
      }

      const void* address() const noexcept { return (m_type == ExportType::Exact) ? m_ptr : nullptr; }

      const char* forwarder() const noexcept
      {
        return (m_type == ExportType::Forwarder) ? static_cast<const char*>(m_ptr) : nullptr;
      }

      unsigned int ordinal() const noexcept { return m_ordinal; }
      ExportType type() const noexcept { return m_type; }
    };

   private:
    static constexpr unsigned int kMaxExports = 0x100000u;

    const PeView<arch, itype>& m_pe;
    const typename GenericTypes::ImgDataDir* m_directory;
    const typename DirExports::Type* m_descriptor;
    Tables m_tables;
    unsigned int m_functionCount;
    unsigned int m_nameCount;
    std::vector<Rva> m_nameRvaByFunction;
    bool m_valid;

    Export makeExport(const unsigned int unbiasedOrdinal) const noexcept
    {
      if (!m_valid || unbiasedOrdinal >= m_functionCount || !m_tables.exportAddressTable)
      {
        return Export{};
      }
      const auto& exportEntry = m_tables.exportAddressTable[unbiasedOrdinal];
      const unsigned int ord = ordinalBase() + unbiasedOrdinal;
      if (contains(exportEntry.address))
      {
        const char* const fwd =
            detail::cstringRva(m_pe.detailModel(), exportEntry.forwarderString, itype == ImgType::Module);
        if (!fwd)
        {
          return Export{};
        }
        return Export(fwd, ord, ExportType::Forwarder);
      }
      const void* const addr =
          exportEntry.address ? m_pe.template byRva<void>(exportEntry.address) : nullptr;
      return Export(addr, ord, ExportType::Exact);
    }

   public:
    explicit Exports(const PeView<arch, itype>& pe) noexcept
        : m_pe(pe),
          m_directory(pe.directory(DirExports::k_id)),
          m_descriptor(nullptr),
          m_tables{},
          m_functionCount(0),
          m_nameCount(0),
          m_valid(false)
    {
      const auto dir = pe.template directory<DirExports>();
      if (!dir.valid() || !dir.ptr)
      {
        return;
      }
      m_descriptor = dir.ptr;
      const bool module = (itype == ImgType::Module);

      const auto mapTable = [&](const Rva rva, const std::size_t elementSize, const std::size_t align,
                                const unsigned int declared, const void*& outPtr,
                                unsigned int& outCount) noexcept -> bool {
        outPtr = nullptr;
        outCount = 0;
        if (declared == 0)
        {
          return true;
        }
        if (rva == 0 || declared > kMaxExports)
        {
          return false;
        }
        const std::size_t available = detail::rvaAvailable(pe.detailModel(), rva, module);
        if (available == 0 || static_cast<std::size_t>(declared) > available / elementSize)
        {
          return false;
        }
        const std::size_t bytes = static_cast<std::size_t>(declared) * elementSize;
        const void* const p = detail::mapRva(pe.detailModel(), rva, bytes, align, module);
        if (!p)
        {
          return false;
        }
        outPtr = p;
        outCount = declared;
        return true;
      };

      const void* functions = nullptr;
      unsigned int functionCount = 0;
      if (!mapTable(m_descriptor->AddressOfFunctions,
                    sizeof(typename GenericTypes::ExportAddressTableEntry),
                    alignof(typename GenericTypes::ExportAddressTableEntry), m_descriptor->NumberOfFunctions,
                    functions, functionCount))
      {
        return;
      }
      const void* names = nullptr;
      unsigned int nameCount = 0;
      if (!mapTable(m_descriptor->AddressOfNames, sizeof(Rva), alignof(Rva), m_descriptor->NumberOfNames, names,
                    nameCount))
      {
        return;
      }
      const void* ordinals = nullptr;
      unsigned int ordinalCount = 0;
      if (!mapTable(m_descriptor->AddressOfNameOrdinals, sizeof(Ordinal), alignof(Ordinal),
                    m_descriptor->NumberOfNames, ordinals, ordinalCount))
      {
        return;
      }

      m_tables.exportAddressTable = static_cast<const typename GenericTypes::ExportAddressTableEntry*>(functions);
      m_tables.namePointerTable = static_cast<const Rva*>(names);
      m_tables.nameOrdinalTable = static_cast<const Ordinal*>(ordinals);
      m_functionCount = functionCount;
      m_nameCount = nameCount;
      (void)ordinalCount;

      try
      {
        m_nameRvaByFunction.assign(m_functionCount, 0);
      }
      catch (...)
      {
        m_functionCount = 0;
        m_nameCount = 0;
        m_tables = Tables{};
        return;
      }

      for (unsigned int i = 0; i < m_nameCount; ++i)
      {
        const Ordinal ordinalIndex = m_tables.nameOrdinalTable[i];
        if (ordinalIndex >= m_functionCount || m_nameRvaByFunction[ordinalIndex] != 0)
        {
          continue;
        }
        const Rva nameRva = m_tables.namePointerTable[i];
        if (nameRva != 0)
        {
          m_nameRvaByFunction[ordinalIndex] = nameRva;
        }
      }
      m_valid = true;
    }

    const PeView<arch, itype>& pe() const noexcept { return m_pe; }

    Rva directoryRva() const noexcept
    {
      return m_directory ? static_cast<Rva>(m_directory->VirtualAddress) : 0u;
    }

    unsigned int directorySize() const noexcept
    {
      return m_directory ? static_cast<unsigned int>(m_directory->Size) : 0u;
    }

    const Tables& tables() const noexcept { return m_tables; }

    bool contains(const Rva rva) const noexcept
    {
      if (!m_valid || !m_directory || m_directory->Size == 0)
      {
        return false;
      }
      const std::uint64_t start = m_directory->VirtualAddress;
      const std::uint64_t end = start + m_directory->Size;
      return static_cast<std::uint64_t>(rva) >= start && static_cast<std::uint64_t>(rva) < end;
    }

    const typename DirExports::Type* descriptor() const noexcept { return m_descriptor; }

    bool valid() const noexcept { return m_valid; }

    unsigned int count() const noexcept { return m_valid ? m_functionCount : 0u; }

    const char* moduleName() const noexcept
    {
      if (!m_descriptor)
      {
        return nullptr;
      }
      return detail::cstringRva(m_pe.detailModel(), m_descriptor->Name, itype == ImgType::Module);
    }

    unsigned int ordinalBase() const noexcept
    {
      return m_descriptor ? static_cast<unsigned int>(m_descriptor->Base) : 0u;
    }

    Rva nameRvaAt(const unsigned int index) const noexcept
    {
      if (!m_valid || index >= m_nameRvaByFunction.size())
      {
        return 0;
      }
      return m_nameRvaByFunction[index];
    }

    FunctionIterator begin() const noexcept { return FunctionIterator(*this, 0); }
    FunctionIterator end() const noexcept { return FunctionIterator(*this, count()); }

    Export find(const char* const funcName) const noexcept
    {
      if (!funcName || !m_valid || m_nameCount == 0 || !m_tables.namePointerTable ||
          !m_tables.nameOrdinalTable)
      {
        return {};
      }
      const bool module = (itype == ImgType::Module);
      unsigned int left = 0;
      unsigned int right = m_nameCount;
      while (left < right)
      {
        const unsigned int pos = left + (right - left) / 2;
        const char* const tableName =
            detail::cstringRva(m_pe.detailModel(), m_tables.namePointerTable[pos], module);
        if (!tableName)
        {
          return {};
        }
        const int cmp = std::strcmp(tableName, funcName);
        if (cmp < 0)
        {
          left = pos + 1;
        }
        else
        {
          right = pos;
        }
      }
      if (left >= m_nameCount)
      {
        return {};
      }
      const char* const found = detail::cstringRva(m_pe.detailModel(), m_tables.namePointerTable[left], module);
      if (!found || std::strcmp(found, funcName) != 0)
      {
        return {};
      }
      const Ordinal unbiasedOrdinal = m_tables.nameOrdinalTable[left];
      if (unbiasedOrdinal >= m_functionCount)
      {
        return {};
      }
      return makeExport(unbiasedOrdinal);
    }

    Export find(const unsigned int ordinal) const noexcept
    {
      if (!m_valid)
      {
        return {};
      }
      const unsigned int base = ordinalBase();
      if (ordinal < base)
      {
        return {};
      }
      const std::uint64_t unbiased = static_cast<std::uint64_t>(ordinal) - base;
      if (unbiased >= m_functionCount)
      {
        return {};
      }
      return makeExport(static_cast<unsigned int>(unbiased));
    }
  };

  template <Arch arch, ImgType itype>
  class Relocs
  {
   public:
    class PageEntry;

    class RelocEntry
    {
     private:
      const PageEntry& m_page;
      unsigned int m_index;

     public:
      RelocEntry(const PageEntry& page, const unsigned int index) noexcept : m_page(page), m_index(index) {}

      const PageEntry& page() const noexcept { return m_page; }

      const Reloc* reloc() const noexcept
      {
        if (m_index >= m_page.count())
        {
          return nullptr;
        }
        const auto* const desc = m_page.descriptor();
        if (!desc)
        {
          return nullptr;
        }
        const auto* const base = reinterpret_cast<const unsigned char*>(desc) + sizeof(DirRelocs::Type);
        const auto* const relocs = reinterpret_cast<const Reloc*>(base);
        return &relocs[m_index];
      }

      const void* addr() const noexcept
      {
        const auto* const r = reloc();
        const auto* const desc = m_page.descriptor();
        if (!r || !desc)
        {
          return nullptr;
        }
        const std::uint64_t rva = static_cast<std::uint64_t>(desc->VirtualAddress) + r->offsetInPage;
        if (rva > std::numeric_limits<Rva>::max())
        {
          return nullptr;
        }
        return m_page.relocs().pe().template byRva<void>(static_cast<Rva>(rva));
      }

      bool valid() const noexcept { return m_index < m_page.count(); }

      bool operator==(const RelocEntry& entry) const noexcept { return m_index == entry.m_index; }

      bool operator==(typename Iterator<RelocEntry>::TheEnd) const noexcept { return !valid(); }

      RelocEntry& operator++() noexcept
      {
        if (m_index != std::numeric_limits<unsigned int>::max())
        {
          ++m_index;
        }
        return *this;
      }
    };

    using RelocIterator = Iterator<RelocEntry>;

    class PageEntry
    {
     private:
      const Relocs& m_relocs;
      const typename DirRelocs::Type* m_entry;
      const unsigned char* m_end;

     public:
      PageEntry(const Relocs& relocs, const typename DirRelocs::Type* const entry) noexcept
          : m_relocs(relocs), m_entry(entry), m_end(nullptr)
      {
        const auto dir = m_relocs.descriptor();
        if (dir.valid() && dir.ptr && entry && entry >= dir.ptr &&
            reinterpret_cast<const unsigned char*>(entry) < reinterpret_cast<const unsigned char*>(dir.ptr) + dir.size)
        {
          m_end = reinterpret_cast<const unsigned char*>(dir.ptr) + dir.size;
        }
      }

      PageEntry(const Relocs& relocs, const typename DirRelocs::Type* const entry,
                const unsigned char* const end) noexcept
          : m_relocs(relocs), m_entry(entry), m_end(end)
      {
      }

      const Relocs& relocs() const noexcept { return m_relocs; }

      bool valid() const noexcept
      {
        if (!m_entry || !m_end)
        {
          return false;
        }
        if ((reinterpret_cast<std::uintptr_t>(m_entry) % alignof(typename DirRelocs::Type)) != 0)
        {
          return false;
        }
        const auto* const b = reinterpret_cast<const unsigned char*>(m_entry);
        if (b >= m_end || static_cast<std::size_t>(m_end - b) < sizeof(typename DirRelocs::Type))
        {
          return false;
        }
        const std::uint32_t blockSize = m_entry->SizeOfBlock;
        if (m_entry->VirtualAddress == 0 || blockSize < sizeof(typename DirRelocs::Type) ||
            (blockSize % alignof(typename DirRelocs::Type)) != 0 ||
            static_cast<std::size_t>(blockSize) > static_cast<std::size_t>(m_end - b))
        {
          return false;
        }
        return true;
      }

      const typename DirRelocs::Type* descriptor() const noexcept { return m_entry; }

      const void* page() const noexcept
      {
        if (!valid())
        {
          return nullptr;
        }
        return m_relocs.pe().template byRva<void>(m_entry->VirtualAddress);
      }

      unsigned int count() const noexcept
      {
        if (!valid())
        {
          return 0;
        }
        return (m_entry->SizeOfBlock - static_cast<std::uint32_t>(sizeof(typename DirRelocs::Type))) /
               static_cast<std::uint32_t>(sizeof(Reloc));
      }

      bool operator==(const PageEntry& entry) const noexcept { return descriptor() == entry.descriptor(); }

      bool operator==(typename Iterator<PageEntry>::TheEnd) const noexcept { return !valid(); }

      PageEntry& operator++() noexcept
      {
        if (!valid())
        {
          m_entry = nullptr;
          m_end = nullptr;
          return *this;
        }
        const std::uint32_t blockSize = m_entry->SizeOfBlock;
        if ((blockSize % alignof(typename DirRelocs::Type)) != 0)
        {
          m_entry = nullptr;
          m_end = nullptr;
          return *this;
        }
        const auto* const b = reinterpret_cast<const unsigned char*>(m_entry);
        const auto* const next = b + blockSize;
        if (next < m_end &&
            static_cast<std::size_t>(m_end - next) >= sizeof(typename DirRelocs::Type))
        {
          m_entry = reinterpret_cast<const typename DirRelocs::Type*>(next);
        }
        else
        {
          m_entry = nullptr;
          m_end = nullptr;
        }
        return *this;
      }

      RelocIterator begin() const noexcept { return RelocIterator(*this, 0); }
      RelocIterator end() const noexcept { return RelocIterator(*this, count()); }
    };

    using PageIterator = Iterator<PageEntry>;

   private:
    const PeView<arch, itype>& m_pe;
    const DirectoryDescriptor<DirRelocs> m_descriptor;

   public:
    explicit Relocs(const PeView<arch, itype>& pe) noexcept
        : m_pe(pe), m_descriptor(pe.template directory<DirRelocs>())
    {
    }

    const PeView<arch, itype>& pe() const noexcept { return m_pe; }

    DirectoryDescriptor<DirRelocs> descriptor() const noexcept { return m_descriptor; }

    bool valid() const noexcept
    {
      return m_descriptor.valid() && m_descriptor.ptr &&
             m_descriptor.size >= sizeof(typename DirRelocs::Type);
    }

    PageIterator begin() const noexcept
    {
      if (!valid())
      {
        return PageIterator(PageEntry(*this, nullptr, nullptr));
      }
      const auto* const end = reinterpret_cast<const unsigned char*>(m_descriptor.ptr) + m_descriptor.size;
      return PageIterator(PageEntry(*this, m_descriptor.ptr, end));
    }

    PageIterator end() const noexcept { return PageIterator(PageEntry(*this, nullptr, nullptr)); }
  };

  template <Arch arch, ImgType itype>
  class Exceptions
  {
   public:
    class RuntimeFunctionEntry
    {
     private:
      const typename DirExceptions::Type* m_runtimeFunction;
      const typename DirExceptions::Type* m_end;

     public:
      explicit RuntimeFunctionEntry(const typename DirExceptions::Type* runtimeFunction) noexcept
          : m_runtimeFunction(runtimeFunction),
            m_end(runtimeFunction ? runtimeFunction + 1 : nullptr)
      {
      }

      RuntimeFunctionEntry(const typename DirExceptions::Type* runtimeFunction,
                           const typename DirExceptions::Type* end) noexcept
          : m_runtimeFunction(runtimeFunction), m_end(end)
      {
      }

      const typename DirExceptions::Type* runtimeFunction() const noexcept
      {
        return valid() ? m_runtimeFunction : nullptr;
      }

      bool valid() const noexcept
      {
        return m_runtimeFunction && m_end && m_runtimeFunction < m_end &&
               m_runtimeFunction->BeginAddress != 0;
      }

      bool operator==(const RuntimeFunctionEntry& entry) const noexcept
      {
        return runtimeFunction_() == entry.runtimeFunction_();
      }

      bool operator==(typename Iterator<RuntimeFunctionEntry>::TheEnd) const noexcept { return !valid(); }

      RuntimeFunctionEntry& operator++() noexcept
      {
        if (m_runtimeFunction && m_end && m_runtimeFunction < m_end)
        {
          ++m_runtimeFunction;
        }
        return *this;
      }

     private:
      const typename DirExceptions::Type* runtimeFunction_() const noexcept { return m_runtimeFunction; }
    };

    using RuntimeFunctionIterator = Iterator<RuntimeFunctionEntry>;

   private:
    const DirectoryDescriptor<DirExceptions> m_descriptor;

   public:
    explicit Exceptions(const PeView<arch, itype>& pe) noexcept
        : m_descriptor(pe.template directory<DirExceptions>())
    {
    }

    const DirectoryDescriptor<DirExceptions>& descriptor() const noexcept { return m_descriptor; }

    bool valid() const noexcept
    {
      return m_descriptor.valid() && m_descriptor.ptr &&
             m_descriptor.size >= sizeof(typename DirExceptions::Type);
    }

    RuntimeFunctionIterator begin() const noexcept
    {
      if (!valid())
      {
        return RuntimeFunctionIterator(RuntimeFunctionEntry(nullptr, nullptr));
      }
      const std::size_t count = m_descriptor.size / sizeof(typename DirExceptions::Type);
      const auto* const first = m_descriptor.ptr;
      return RuntimeFunctionIterator(RuntimeFunctionEntry(first, first + count));
    }

    RuntimeFunctionIterator end() const noexcept
    {
      if (!valid())
      {
        return RuntimeFunctionIterator(RuntimeFunctionEntry(nullptr, nullptr));
      }
      const std::size_t count = m_descriptor.size / sizeof(typename DirExceptions::Type);
      const auto* const end = m_descriptor.ptr + count;
      return RuntimeFunctionIterator(RuntimeFunctionEntry(end, end));
    }
  };

  template <Arch arch, ImgType itype>
  class Tls
  {
   public:
    class CallbackEntry
    {
     private:
      const Tls& m_tls;
      std::size_t m_index;

     public:
      CallbackEntry(const Tls& tls, const typename GenericTypes::FnImageTlsCallback* const callbacks) noexcept
          : m_tls(tls), m_index(0)
      {
        const auto* const base = tls.callbacks();
        if (callbacks && base && callbacks >= base)
        {
          m_index = static_cast<std::size_t>(callbacks - base);
        }
        else if (callbacks)
        {
          m_index = tls.callbackCount();
        }
      }

      CallbackEntry(const Tls& tls, const std::size_t index) noexcept : m_tls(tls), m_index(index) {}

      typename GenericTypes::FnImageTlsCallback callback() const noexcept
      {
        if (m_index >= m_tls.callbackCount())
        {
          return nullptr;
        }
        const auto* const rvas = detail::tlsCallbackRvas(m_tls.pe().detailModel(), nullptr);
        if (!rvas)
        {
          return nullptr;
        }
        const Rva rva = rvas[m_index];
        if (rva == 0)
        {
          return nullptr;
        }
        const void* const target = m_tls.pe().template byRva<void>(rva);
        if (!target)
        {
          return nullptr;
        }
        typename GenericTypes::FnImageTlsCallback result = nullptr;
        const void* bits = target;
        const std::size_t n = sizeof(result) < sizeof(bits) ? sizeof(result) : sizeof(bits);
        std::memcpy(&result, &bits, n);
        return result;
      }

      bool valid() const noexcept
      {
        return m_tls.valid() && m_index < m_tls.callbackCount();
      }

      bool operator==(const CallbackEntry& entry) const noexcept { return m_index == entry.m_index; }

      bool operator==(typename Iterator<CallbackEntry>::TheEnd) const noexcept { return !valid(); }

      CallbackEntry& operator++() noexcept
      {
        if (m_index != std::numeric_limits<std::size_t>::max())
        {
          ++m_index;
        }
        return *this;
      }
    };

    using CallbackIterator = Iterator<CallbackEntry>;

   private:
    const PeView<arch, itype>& m_pe;
    const DirectoryDescriptor<DirTls<detail::resolveArch(arch)>> m_directory;

   public:
    explicit Tls(const PeView<arch, itype>& pe) noexcept
        : m_pe(pe), m_directory(pe.template directory<DirTls<detail::resolveArch(arch)>>())
    {
    }

    bool valid() const noexcept { return m_directory.valid(); }

    const PeView<arch, itype>& pe() const noexcept { return m_pe; }

    const DirectoryDescriptor<DirTls<detail::resolveArch(arch)>>& descriptor() const noexcept { return m_directory; }

    std::size_t callbackCount() const noexcept
    {
      return valid() ? detail::tlsCallbackCount(m_pe.detailModel()) : 0;
    }

    const typename GenericTypes::FnImageTlsCallback* callbacks() const noexcept
    {
      if (!valid())
      {
        return nullptr;
      }
      return detail::tlsCallbacks(m_pe.detailModel());
    }

    CallbackIterator begin() const noexcept
    {
      if (!valid() || callbackCount() == 0)
      {
        return CallbackIterator(CallbackEntry(*this, callbackCount()));
      }
      return CallbackIterator(CallbackEntry(*this, static_cast<std::size_t>(0)));
    }

    typename CallbackIterator::TheEnd end() const noexcept { return {}; }
  };


  // https://github.com/llvm/llvm-project/blob/main/llvm/include/llvm/Object/CVDebugRecord.h
  namespace CodeView
  {

    //
    // PDB signature:
    //
    //     PDB 2.0: "%s\\%08X%X\\%s",
    //              pdbPath,
    //              signature,
    //              age,
    //              pdbPath
    //
    //     PDB 7.0: "%s\\%08X%04X%04X%02X%02X%02X%02X%02X%02X%02X%02X%X\\%s",
    //              pdbPath,
    //              guid.Data1, guid.Data2, guid.Data3,
    //              guid.Data4[0], guid.Data4[1], guid.Data4[2], guid.Data4[3], guid.Data4[4], guid.Data4[5],
    //              guid.Data4[6], guid.Data4[7], guid.Data4[8], age, pdbPath
    //

    enum class CodeViewMagic : unsigned int
    {
      pdb70 = 0x53445352u,  // RSDS
      pdb20 = 0x3031424Eu,  // NB10
    };

    struct DebugInfoPdb20
    {
      CodeViewMagic magic;
      unsigned int offset;
      unsigned int signature;
      unsigned int age;
      char pdbName[1];
    };

    struct DebugInfoPdb70
    {
      CodeViewMagic magic;
      PeGuid guid;
      unsigned int age;
      char pdbName[1];
    };

    union DebugInfo
    {
      CodeViewMagic magic;
      DebugInfoPdb20 pdb20;
      DebugInfoPdb70 pdb70;
    };

  }  // namespace CodeView

  template <Arch arch, ImgType itype>
  class Debug
  {
   public:
    class DebugEntry
    {
     private:
      const typename DirDebug::Type* m_debugEntry;
      const typename DirDebug::Type* m_end;

     public:
      explicit DebugEntry(const typename DirDebug::Type* const debugEntry) noexcept
          : m_debugEntry(debugEntry), m_end(debugEntry ? debugEntry + 1 : nullptr)
      {
      }

      DebugEntry(const typename DirDebug::Type* const debugEntry,
                 const typename DirDebug::Type* const end) noexcept
          : m_debugEntry(debugEntry), m_end(end)
      {
      }

      const typename DirDebug::Type* debugEntry() const noexcept
      {
        return valid() ? m_debugEntry : nullptr;
      }

      bool valid() const noexcept { return m_debugEntry && m_end && m_debugEntry < m_end; }

      bool operator==(const DebugEntry& entry) const noexcept { return m_debugEntry == entry.m_debugEntry; }

      bool operator==(typename Iterator<DebugEntry>::TheEnd) const noexcept { return !valid(); }

      DebugEntry& operator++() noexcept
      {
        if (m_debugEntry && m_end && m_debugEntry < m_end)
        {
          ++m_debugEntry;
        }
        return *this;
      }
    };

    using DebugIterator = Iterator<DebugEntry>;

   private:
    const PeView<arch, itype>& m_pe;
    const DirectoryDescriptor<DirDebug> m_descriptor;

   public:
    explicit Debug(const PeView<arch, itype>& pe) noexcept
        : m_pe(pe), m_descriptor(pe.template directory<DirDebug>())
    {
    }

    const DirectoryDescriptor<DirDebug>& debugTable() const noexcept { return m_descriptor; }

    bool valid() const noexcept
    {
      return m_descriptor.valid() && m_descriptor.ptr &&
             m_descriptor.size >= sizeof(typename DirDebug::Type);
    }

    unsigned int count() const noexcept
    {
      if (!valid())
      {
        return 0;
      }
      constexpr std::size_t kMaxEntries = 65536u;
      const std::size_t raw = m_descriptor.size / sizeof(typename DirDebug::Type);
      return static_cast<unsigned int>(std::min(raw, kMaxEntries));
    }

    DebugIterator begin() const noexcept
    {
      if (!valid())
      {
        return DebugIterator(DebugEntry(nullptr, nullptr));
      }
      const auto* const first = m_descriptor.ptr;
      return DebugIterator(DebugEntry(first, first + count()));
    }

    DebugIterator end() const noexcept
    {
      if (!valid())
      {
        return DebugIterator(DebugEntry(nullptr, nullptr));
      }
      const auto* const end = m_descriptor.ptr + count();
      return DebugIterator(DebugEntry(end, end));
    }

    const CodeView::DebugInfo* findPdbDebugInfo() const noexcept
    {
      if (!valid())
      {
        return nullptr;
      }
      return detail::findPdbDebugInfo(m_pe.detailModel());
    }
  };


  template <Arch arch, ImgType itype>
  inline Sections PeView<arch, itype>::sections() const noexcept
  {
    if (!headers().valid())
    {
      return Sections{};
    }
    std::size_t count = 0;
    const auto* const data = detail::modelSections(detailModel(), &count);
    if (!data || count == 0)
    {
      return Sections{};
    }
    return Sections(data, count);
  }

  template <Arch arch, ImgType itype>
  inline Imports<arch, itype> PeView<arch, itype>::imports() const noexcept
  {
    return Imports<arch, itype>(*this);
  }

  template <Arch arch, ImgType itype>
  inline DelayedImports<arch, itype> PeView<arch, itype>::delayedImports() const noexcept
  {
    return DelayedImports<arch, itype>(*this);
  }

  template <Arch arch, ImgType itype>
  inline BoundImports<arch, itype> PeView<arch, itype>::boundImports() const noexcept
  {
    return BoundImports<arch, itype>(*this);
  }

  template <Arch arch, ImgType itype>
  inline Exports<arch, itype> PeView<arch, itype>::exports() const noexcept
  {
    return Exports<arch, itype>(*this);
  }

  template <Arch arch, ImgType itype>
  inline Relocs<arch, itype> PeView<arch, itype>::relocs() const noexcept
  {
    return Relocs<arch, itype>(*this);
  }

  template <Arch arch, ImgType itype>
  inline Exceptions<arch, itype> PeView<arch, itype>::exceptions() const noexcept
  {
    return Exceptions<arch, itype>(*this);
  }

  template <Arch arch, ImgType itype>
  inline Tls<arch, itype> PeView<arch, itype>::tls() const noexcept
  {
    return Tls<arch, itype>(*this);
  }

  template <Arch arch, ImgType itype>
  inline Debug<arch, itype> PeView<arch, itype>::debug() const noexcept
  {
    return Debug<arch, itype>(*this);
  }

  using Pe32File = PeView<Arch::X32, ImgType::File>;
  using Pe32Module = PeView<Arch::X32, ImgType::Module>;
  using Pe64File = PeView<Arch::X64, ImgType::File>;
  using Pe64Module = PeView<Arch::X64, ImgType::Module>;

}  // namespace Pe

