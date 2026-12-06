#include "core/PeImage.hpp"

#include "core/Common.hpp"

#include <algorithm>
#include <cstring>

namespace ufr {

MappedFile::~MappedFile() { Close(); }

void MappedFile::Close() {
    if (data_) UnmapViewOfFile(data_);
    if (mapping_) CloseHandle(mapping_);
    if (file_ != INVALID_HANDLE_VALUE) CloseHandle(file_);
    data_ = nullptr;
    mapping_ = nullptr;
    file_ = INVALID_HANDLE_VALUE;
    size_ = 0;
}

bool MappedFile::Open(const std::filesystem::path& file, std::string& error) {
    Close();
    file_ = CreateFileW(file.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                        FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file_ == INVALID_HANDLE_VALUE) {
        error = DescribeFileError(GetLastError());
        return false;
    }
    LARGE_INTEGER size{};
    if (!GetFileSizeEx(file_, &size)) {
        error = DescribeFileError(GetLastError());
        Close();
        return false;
    }
    if (size.QuadPart == 0) {
        error = "arquivo vazio";
        Close();
        return false;
    }
    mapping_ = CreateFileMappingW(file_, nullptr, PAGE_READONLY, 0, 0, nullptr);
    if (!mapping_) {
        error = DescribeFileError(GetLastError());
        Close();
        return false;
    }
    data_ = static_cast<const uint8_t*>(MapViewOfFile(mapping_, FILE_MAP_READ, 0, 0, 0));
    if (!data_) {
        error = DescribeFileError(GetLastError());
        Close();
        return false;
    }
    size_ = static_cast<size_t>(size.QuadPart);
    return true;
}

std::string SectionName(const IMAGE_SECTION_HEADER& s) {
    char name[IMAGE_SIZEOF_SHORT_NAME + 1] = {};
    std::memcpy(name, s.Name, IMAGE_SIZEOF_SHORT_NAME);
    return name;
}

bool ParsePe(const uint8_t* data, size_t size, PeView& out, std::string& error) {
    out = PeView{};
    out.data = data;
    out.size = size;
    if (size < sizeof(IMAGE_DOS_HEADER)) {
        error = "arquivo muito pequeno para ser PE";
        return false;
    }
    IMAGE_DOS_HEADER dos;
    std::memcpy(&dos, data, sizeof(dos));
    if (dos.e_magic != IMAGE_DOS_SIGNATURE) {
        error = "assinatura MZ ausente (não é um executável PE)";
        return false;
    }
    const uint64_t nt_off = static_cast<uint32_t>(dos.e_lfanew);
    if (nt_off + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER) + sizeof(WORD) > size) {
        error = "e_lfanew fora do arquivo";
        return false;
    }
    DWORD signature;
    std::memcpy(&signature, data + nt_off, sizeof(signature));
    if (signature != IMAGE_NT_SIGNATURE) {
        error = "assinatura PE ausente";
        return false;
    }
    IMAGE_FILE_HEADER fh;
    std::memcpy(&fh, data + nt_off + 4, sizeof(fh));
    WORD magic;
    std::memcpy(&magic, data + nt_off + 4 + sizeof(IMAGE_FILE_HEADER), sizeof(magic));

    out.ntOffset = static_cast<uint32_t>(nt_off);
    out.isDll = (fh.Characteristics & IMAGE_FILE_DLL) != 0;
    out.sectionCount = fh.NumberOfSections;

    if (magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC || fh.Machine == IMAGE_FILE_MACHINE_I386) {
        out.arch = PeArch::X86;
        return true;  // o chamador decide (rejeição com aviso)
    }
    if (magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        error = "Optional Header desconhecido";
        return false;
    }
    if (fh.Machine != IMAGE_FILE_MACHINE_AMD64) {
        out.arch = PeArch::Other;
        return true;  // ARM64 etc.
    }
    if (nt_off + sizeof(IMAGE_NT_HEADERS64) > size || fh.SizeOfOptionalHeader < offsetof(IMAGE_OPTIONAL_HEADER64, DataDirectory)) {
        error = "cabeçalho NT truncado";
        return false;
    }
    out.arch = PeArch::X64;
    out.nt64 = reinterpret_cast<const IMAGE_NT_HEADERS64*>(data + nt_off);
    out.sectionTableOffset = static_cast<uint32_t>(nt_off + 4 + sizeof(IMAGE_FILE_HEADER) + fh.SizeOfOptionalHeader);
    if (static_cast<uint64_t>(out.sectionTableOffset) + static_cast<uint64_t>(fh.NumberOfSections) * sizeof(IMAGE_SECTION_HEADER) > size) {
        error = "tabela de seções fora do arquivo";
        return false;
    }
    out.sections = reinterpret_cast<const IMAGE_SECTION_HEADER*>(data + out.sectionTableOffset);
    out.isManaged = out.Directory(IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR).VirtualAddress != 0;
    return true;
}

IMAGE_DATA_DIRECTORY PeView::Directory(int index) const {
    if (!nt64 || index < 0 || static_cast<DWORD>(index) >= nt64->OptionalHeader.NumberOfRvaAndSizes ||
        index >= IMAGE_NUMBEROF_DIRECTORY_ENTRIES)
        return IMAGE_DATA_DIRECTORY{0, 0};
    return nt64->OptionalHeader.DataDirectory[index];
}

std::optional<size_t> PeView::RvaToOffset(uint32_t rva) const {
    if (!nt64) return std::nullopt;
    if (rva < nt64->OptionalHeader.SizeOfHeaders) return rva < size ? std::optional<size_t>(rva) : std::nullopt;
    for (uint16_t i = 0; i < sectionCount; ++i) {
        const auto& s = sections[i];
        const uint32_t vsize = std::max(s.Misc.VirtualSize, s.SizeOfRawData);
        if (rva >= s.VirtualAddress && rva < s.VirtualAddress + vsize) {
            const uint32_t delta = rva - s.VirtualAddress;
            if (delta >= s.SizeOfRawData) return std::nullopt;  // região só virtual (BSS)
            const uint64_t off = static_cast<uint64_t>(s.PointerToRawData) + delta;
            if (off >= size) return std::nullopt;
            return static_cast<size_t>(off);
        }
    }
    return std::nullopt;
}

}  // namespace ufr
