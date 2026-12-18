#define WIN32_LEAN_AND_MEAN
#include "MinHook.h"
#include <softpub.h>
#include <stdint.h>
#include <wincrypt.h>
#include <windows.h>
#include <wintrust.h>

#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS ((LONG)0x00000000L)
#endif
#ifndef STATUS_BAD_COMPRESSION_BUFFER
#define STATUS_BAD_COMPRESSION_BUFFER ((LONG)0xC0000242L)
#endif
#ifndef STATUS_UNSUPPORTED_COMPRESSION
#define STATUS_UNSUPPORTED_COMPRESSION ((LONG)0xC000025FL)
#endif
#ifndef COMPRESSION_FORMAT_XPRESS_HUFF
#define COMPRESSION_FORMAT_XPRESS_HUFF 0x0004
#endif

typedef HRESULT(WINAPI *PFN_DirectInput8Create)(HINSTANCE, DWORD, const GUID *,
                                                LPVOID *, void *);
typedef HRESULT(WINAPI *PFN_DllCanUnloadNow)(void);
typedef HRESULT(WINAPI *PFN_DllGetClassObject)(const GUID *, const GUID *,
                                               LPVOID *);
typedef HRESULT(WINAPI *PFN_DllRegisterServer)(void);
typedef HRESULT(WINAPI *PFN_DllUnregisterServer)(void);

typedef LONG(WINAPI *PFN_WinVerifyTrust)(HWND, GUID *, LPVOID);
typedef DWORD(WINAPI *PFN_CertGetNameStringW)(PCCERT_CONTEXT, DWORD, DWORD,
                                              void *, LPWSTR, DWORD);
typedef void(WINAPI *PFN_Sleep)(DWORD);
typedef int(WINAPI *PFN_MessageBoxW)(HWND, LPCWSTR, LPCWSTR, UINT);
typedef int(WINAPI *PFN_MessageBoxA)(HWND, LPCSTR, LPCSTR, UINT);

typedef LONG(WINAPI *PFN_RtlGetCompressionWorkSpaceSize)(USHORT, PULONG,
                                                         PULONG);
typedef LONG(WINAPI *PFN_RtlDecompressBuffer)(USHORT, PUCHAR, ULONG, PUCHAR,
                                              ULONG, PULONG);
typedef LONG(WINAPI *PFN_RtlDecompressBufferEx)(USHORT, PUCHAR, ULONG, PUCHAR,
                                                ULONG, PULONG, PVOID);
typedef LONG(WINAPI *PFN_RtlDecompressBufferEx2)(USHORT, PUCHAR, ULONG, PUCHAR,
                                                 ULONG, ULONG, PULONG, PVOID);

typedef struct _MY_DELAYLOAD_DESC {
  DWORD Attributes;
  DWORD DllNameRVA;
  DWORD ModuleHandleRVA;
  DWORD ImportAddressTableRVA;
  DWORD ImportNameTableRVA;
  DWORD BoundImportAddressTableRVA;
  DWORD UnloadInformationTableRVA;
  DWORD TimeDateStamp;
} MY_DELAYLOAD_DESC;

static HMODULE g_realMod = NULL;
static uintptr_t g_modBase = 0;
static uintptr_t g_modEnd = 0;
static HANDLE g_logFile = INVALID_HANDLE_VALUE;
static volatile LONG g_stretchedSleeps = 0;

static PFN_WinVerifyTrust orig_WinVerifyTrust = NULL;
static PFN_CertGetNameStringW orig_CertGetNameStringW = NULL;
static PFN_Sleep orig_Sleep = NULL;
static PFN_MessageBoxW orig_MessageBoxW = NULL;
static PFN_MessageBoxA orig_MessageBoxA = NULL;
static PFN_RtlGetCompressionWorkSpaceSize orig_RtlGetCompressionWorkSpaceSize =
    NULL;
static PFN_RtlDecompressBuffer orig_RtlDecompressBuffer = NULL;
static PFN_RtlDecompressBufferEx orig_RtlDecompressBufferEx = NULL;
static PFN_RtlDecompressBufferEx2 orig_RtlDecompressBufferEx2 = NULL;

/* ---------------- 无锁、无 CRT 基础工具与日志 ---------------- */

static WCHAR ascii_lower(WCHAR c) {
  return (c >= L'A' && c <= L'Z') ? (WCHAR)(c + 32) : c;
}

static size_t my_wcslen(const WCHAR *s) {
  size_t n = 0;
  while (s && s[n])
    n++;
  return n;
}

static int my_streq(const char *a, const char *b) {
  if (!a || !b)
    return 0;
  while (*a && *b) {
    if (*a != *b)
      return 0;
    a++;
    b++;
  }
  return *a == *b;
}

static int wcs_ends_with_i(const WCHAR *str, const WCHAR *suffix) {
  size_t slen = my_wcslen(str);
  size_t suflen = my_wcslen(suffix);
  if (slen < suflen)
    return 0;
  for (size_t i = 0; i < suflen; i++) {
    if (ascii_lower(str[slen - suflen + i]) != ascii_lower(suffix[i]))
      return 0;
  }
  return 1;
}

static char *buf_append_str(char *p, char *end, const char *s) {
  while (s && *s && p < end)
    *p++ = *s++;
  return p;
}

static char *buf_append_wstr(char *p, char *end, const WCHAR *s) {
  while (s && *s && p < end) {
    WCHAR c = *s++;
    *p++ = (c >= 0x20 && c < 0x7F) ? (char)c : '?';
  }
  return p;
}

static char *buf_append_hex(char *p, char *end, uint64_t v) {
  static const char hex[] = "0123456789abcdef";
  p = buf_append_str(p, end, "0x");
  char tmp[16];
  int n = 0;
  if (v == 0)
    tmp[n++] = '0';
  else {
    while (v) {
      tmp[n++] = hex[v & 0xF];
      v >>= 4;
    }
  }
  while (n > 0 && p < end)
    *p++ = tmp[--n];
  return p;
}

static void log_write(const char *buf, size_t len) {
  if (g_logFile != INVALID_HANDLE_VALUE && len > 0) {
    DWORD written = 0;
    WriteFile(g_logFile, buf, (DWORD)len, &written, NULL);
  }
}

static void log_line_kv(const char *tag, uint64_t a, uint64_t b, uint64_t c) {
  char buf[256];
  char *p = buf, *end = buf + sizeof(buf) - 2;
  p = buf_append_str(p, end, tag);
  p = buf_append_str(p, end, " a=");
  p = buf_append_hex(p, end, a);
  p = buf_append_str(p, end, " b=");
  p = buf_append_hex(p, end, b);
  p = buf_append_str(p, end, " c=");
  p = buf_append_hex(p, end, c);
  *p++ = '\r';
  *p++ = '\n';
  log_write(buf, (size_t)(p - buf));
}

static void log_line_str(const char *tag, const char *s) {
  char buf[256];
  char *p = buf, *end = buf + sizeof(buf) - 2;
  p = buf_append_str(p, end, tag);
  p = buf_append_str(p, end, s);
  *p++ = '\r';
  *p++ = '\n';
  log_write(buf, (size_t)(p - buf));
}

static void open_log(HINSTANCE hSelf) {
  WCHAR path[MAX_PATH];
  DWORD len = GetModuleFileNameW(hSelf, path, MAX_PATH);
  if (len > 0 && len < MAX_PATH) {
    DWORD i = len;
    while (i > 0 && path[i - 1] != L'\\' && path[i - 1] != L'/')
      i--;
    const WCHAR name[] = L"bf1_proxy.log";
    size_t nlen = my_wcslen(name);
    if (i + nlen < MAX_PATH) {
      for (size_t k = 0; k <= nlen; k++)
        path[i + k] = name[k];
      g_logFile =
          CreateFileW(path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                      NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    }
  }
}

/* ---------------- MS-XCA 2.2.4 XPRESS-Huffman 解压 ---------------- */

static inline uint32_t read_u16_safe(const uint8_t *in, size_t *pos,
                                     size_t end) {
  uint32_t v = 0;
  if (*pos + 2 <= end) {
    v = (uint32_t)in[*pos] | ((uint32_t)in[*pos + 1] << 8);
    *pos += 2;
  } else if (*pos < end) {
    v = (uint32_t)in[*pos];
    *pos += 1;
  }
  return v;
}

static inline void consume_bits(const uint8_t *in, size_t *pos, size_t end,
                                uint32_t *next_bits, int *extra_bits, int n) {
  *next_bits <<= n;
  *extra_bits -= n;
  if (*extra_bits < 0) {
    uint32_t w = read_u16_safe(in, pos, end);
    *next_bits |= w << (-(*extra_bits));
    *extra_bits += 16;
  }
}

static LONG xpress_huff_decompress(uint8_t *out, size_t out_size,
                                   const uint8_t *in, size_t in_size,
                                   size_t chunk_sz, ULONG *final_size,
                                   void *workspace) {
  if (!out || !in)
    return STATUS_BAD_COMPRESSION_BUFFER;
  if (in_size == 0) {
    if (final_size)
      *final_size = 0;
    return STATUS_SUCCESS;
  }
  if (chunk_sz == 0)
    chunk_sz = 65536;

  uint16_t *table = (uint16_t *)workspace;
  int alloc_table = 0;
  if (!table) {
    table = (uint16_t *)VirtualAlloc(NULL, 32768 * sizeof(uint16_t),
                                     MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!table)
      return STATUS_BAD_COMPRESSION_BUFFER;
    alloc_table = 1;
  }

  LONG status = STATUS_SUCCESS;
  size_t in_pos = 0;
  size_t out_pos = 0;
  int done = 0;

  while (!done && out_pos < out_size && in_pos < in_size) {
    if (in_pos + 256 > in_size) {
      status = STATUS_BAD_COMPRESSION_BUFFER;
      break;
    }

    uint8_t lens[512];
    for (int i = 0; i < 256; i++) {
      lens[2 * i] = in[in_pos + i] & 0x0F;
      lens[2 * i + 1] = in[in_pos + i] >> 4;
    }
    in_pos += 256;

    uint32_t pos = 0;
    for (int bits = 1; bits <= 15; bits++) {
      for (int sym = 0; sym < 512; sym++) {
        if (lens[sym] == bits) {
          uint32_t count = 1u << (15 - bits);
          if (pos + count > 32768) {
            status = STATUS_BAD_COMPRESSION_BUFFER;
            goto cleanup;
          }
          uint16_t entry = (uint16_t)((sym << 4) | bits);
          for (uint32_t k = 0; k < count; k++) {
            table[pos++] = entry;
          }
        }
      }
    }
    if (pos != 32768) {
      status = STATUS_BAD_COMPRESSION_BUFFER;
      goto cleanup;
    }

    uint32_t w0 = read_u16_safe(in, &in_pos, in_size);
    uint32_t w1 = read_u16_safe(in, &in_pos, in_size);
    uint32_t next_bits = (w0 << 16) | w1;
    int extra_bits = 16;

    size_t block_end = out_pos + chunk_sz;
    if (block_end > out_size)
      block_end = out_size;

    while (out_pos < block_end) {
      uint16_t entry = table[next_bits >> 17];
      uint32_t sym = entry >> 4;
      int blen = entry & 0x0F;
      consume_bits(in, &in_pos, in_size, &next_bits, &extra_bits, blen);

      if (sym < 256) {
        out[out_pos++] = (uint8_t)sym;
      } else {
        if (sym == 256) {
          int at_end = (next_bits == 0);
          if (at_end && in_pos < in_size) {
            if (in_size - in_pos <= 2) {
              for (size_t k = in_pos; k < in_size; k++) {
                if (in[k] != 0) {
                  at_end = 0;
                  break;
                }
              }
            } else {
              at_end = 0;
            }
          }
          if (at_end || out_pos == 0 || out_pos + 3 > out_size) {
            done = 1;
            break;
          }
        }

        uint32_t mlen = sym & 0x0F;
        int obits = (int)((sym - 256) >> 4);

        if (mlen == 15) {
          if (in_pos >= in_size) {
            status = STATUS_BAD_COMPRESSION_BUFFER;
            goto cleanup;
          }
          uint32_t extra = in[in_pos++];
          if (extra < 255) {
            mlen = 15 + extra;
          } else {
            if (in_pos + 2 > in_size) {
              status = STATUS_BAD_COMPRESSION_BUFFER;
              goto cleanup;
            }
            uint32_t w = (uint32_t)in[in_pos] | ((uint32_t)in[in_pos + 1] << 8);
            in_pos += 2;
            if (w == 0) {
              if (in_pos + 4 > in_size) {
                status = STATUS_BAD_COMPRESSION_BUFFER;
                goto cleanup;
              }
              w = (uint32_t)in[in_pos] | ((uint32_t)in[in_pos + 1] << 8) |
                  ((uint32_t)in[in_pos + 2] << 16) |
                  ((uint32_t)in[in_pos + 3] << 24);
              in_pos += 4;
            }
            mlen = w;
          }
        }
        mlen += 3;

        uint32_t offset = 1u << obits;
        if (obits > 0) {
          offset += (next_bits >> (32 - obits));
          consume_bits(in, &in_pos, in_size, &next_bits, &extra_bits, obits);
        }

        if (offset == 0 || offset > out_pos || mlen > out_size - out_pos) {
          status = STATUS_BAD_COMPRESSION_BUFFER;
          goto cleanup;
        }
        for (uint32_t i = 0; i < mlen; i++) {
          out[out_pos] = out[out_pos - offset];
          out_pos++;
        }
      }
    }
  }

cleanup:
  if (alloc_table)
    VirtualFree(table, 0, MEM_RELEASE);
  if (status == STATUS_SUCCESS && final_size) {
    *final_size = (ULONG)out_pos;
  }
  return status;
}

/* ---------------- ntdll 压缩 API Hook ---------------- */

static LONG WINAPI hook_RtlGetCompressionWorkSpaceSize(
    USHORT CompressionFormatAndEngine, PULONG CompressBufferWorkSpaceSize,
    PULONG CompressFragmentWorkSpaceSize) {
  if ((CompressionFormatAndEngine & 0x00FF) == COMPRESSION_FORMAT_XPRESS_HUFF) {
    if (CompressBufferWorkSpaceSize)
      *CompressBufferWorkSpaceSize = 0x20000;
    if (CompressFragmentWorkSpaceSize)
      *CompressFragmentWorkSpaceSize = 0x20000;
    return STATUS_SUCCESS;
  }
  if (orig_RtlGetCompressionWorkSpaceSize) {
    return orig_RtlGetCompressionWorkSpaceSize(CompressionFormatAndEngine,
                                               CompressBufferWorkSpaceSize,
                                               CompressFragmentWorkSpaceSize);
  }
  return STATUS_UNSUPPORTED_COMPRESSION;
}

static LONG WINAPI hook_RtlDecompressBuffer(USHORT CompressionFormat,
                                            PUCHAR UncompressedBuffer,
                                            ULONG UncompressedBufferSize,
                                            PUCHAR CompressedBuffer,
                                            ULONG CompressedBufferSize,
                                            PULONG FinalUncompressedSize) {
  if ((CompressionFormat & 0x00FF) == COMPRESSION_FORMAT_XPRESS_HUFF) {
    LONG st = xpress_huff_decompress(UncompressedBuffer, UncompressedBufferSize,
                                     CompressedBuffer, CompressedBufferSize,
                                     65536, FinalUncompressedSize, NULL);
    log_line_kv("[XCA] RtlDecompressBuffer", CompressedBufferSize,
                FinalUncompressedSize ? *FinalUncompressedSize : 0,
                (uint32_t)st);
    return st;
  }
  if (orig_RtlDecompressBuffer) {
    return orig_RtlDecompressBuffer(
        CompressionFormat, UncompressedBuffer, UncompressedBufferSize,
        CompressedBuffer, CompressedBufferSize, FinalUncompressedSize);
  }
  return STATUS_UNSUPPORTED_COMPRESSION;
}

static LONG WINAPI hook_RtlDecompressBufferEx(
    USHORT CompressionFormat, PUCHAR UncompressedBuffer,
    ULONG UncompressedBufferSize, PUCHAR CompressedBuffer,
    ULONG CompressedBufferSize, PULONG FinalUncompressedSize, PVOID WorkSpace) {
  if ((CompressionFormat & 0x00FF) == COMPRESSION_FORMAT_XPRESS_HUFF) {
    LONG st = xpress_huff_decompress(UncompressedBuffer, UncompressedBufferSize,
                                     CompressedBuffer, CompressedBufferSize,
                                     65536, FinalUncompressedSize, WorkSpace);
    log_line_kv("[XCA] RtlDecompressBufferEx", CompressedBufferSize,
                FinalUncompressedSize ? *FinalUncompressedSize : 0,
                (uint32_t)st);
    return st;
  }
  if (orig_RtlDecompressBufferEx) {
    return orig_RtlDecompressBufferEx(CompressionFormat, UncompressedBuffer,
                                      UncompressedBufferSize, CompressedBuffer,
                                      CompressedBufferSize,
                                      FinalUncompressedSize, WorkSpace);
  }
  if (orig_RtlDecompressBuffer) {
    return orig_RtlDecompressBuffer(
        CompressionFormat, UncompressedBuffer, UncompressedBufferSize,
        CompressedBuffer, CompressedBufferSize, FinalUncompressedSize);
  }
  return STATUS_UNSUPPORTED_COMPRESSION;
}

static LONG WINAPI hook_RtlDecompressBufferEx2(
    USHORT CompressionFormat, PUCHAR UncompressedBuffer,
    ULONG UncompressedBufferSize, PUCHAR CompressedBuffer,
    ULONG CompressedBufferSize, ULONG UncompressedChunkSize,
    PULONG FinalUncompressedSize, PVOID WorkSpace) {
  if ((CompressionFormat & 0x00FF) == COMPRESSION_FORMAT_XPRESS_HUFF) {
    LONG st = xpress_huff_decompress(
        UncompressedBuffer, UncompressedBufferSize, CompressedBuffer,
        CompressedBufferSize,
        UncompressedChunkSize ? UncompressedChunkSize : 65536,
        FinalUncompressedSize, WorkSpace);
    log_line_kv("[XCA] RtlDecompressBufferEx2", CompressedBufferSize,
                FinalUncompressedSize ? *FinalUncompressedSize : 0,
                (uint32_t)st);
    return st;
  }
  if (orig_RtlDecompressBufferEx2) {
    return orig_RtlDecompressBufferEx2(
        CompressionFormat, UncompressedBuffer, UncompressedBufferSize,
        CompressedBuffer, CompressedBufferSize, UncompressedChunkSize,
        FinalUncompressedSize, WorkSpace);
  }
  if (orig_RtlDecompressBuffer) {
    return orig_RtlDecompressBuffer(
        CompressionFormat, UncompressedBuffer, UncompressedBufferSize,
        CompressedBuffer, CompressedBufferSize, FinalUncompressedSize);
  }
  return STATUS_UNSUPPORTED_COMPRESSION;
}

/* ---------------- 改写 cabinet.dll 的 IAT / 延迟导入表 ---------------- */

static void *lookup_xca_replacement(const char *funcName) {
  if (my_streq(funcName, "RtlGetCompressionWorkSpaceSize"))
    return (void *)&hook_RtlGetCompressionWorkSpaceSize;
  if (my_streq(funcName, "RtlDecompressBuffer"))
    return (void *)&hook_RtlDecompressBuffer;
  if (my_streq(funcName, "RtlDecompressBufferEx"))
    return (void *)&hook_RtlDecompressBufferEx;
  if (my_streq(funcName, "RtlDecompressBufferEx2"))
    return (void *)&hook_RtlDecompressBufferEx2;
  return NULL;
}

static void patch_thunk_pair(uintptr_t base, IMAGE_THUNK_DATA *origThunk,
                             IMAGE_THUNK_DATA *iatThunk) {
  if (!origThunk || !iatThunk)
    return;
  for (; origThunk->u1.AddressOfData; origThunk++, iatThunk++) {
    if (IMAGE_SNAP_BY_ORDINAL(origThunk->u1.Ordinal))
      continue;
    IMAGE_IMPORT_BY_NAME *imp =
        (IMAGE_IMPORT_BY_NAME *)(base + origThunk->u1.AddressOfData);
    void *rep = lookup_xca_replacement((const char *)imp->Name);
    if (rep) {
      DWORD oldProt = 0;
      if (VirtualProtect(&iatThunk->u1.Function, sizeof(void *), PAGE_READWRITE,
                         &oldProt)) {
        iatThunk->u1.Function = (ULONG_PTR)rep;
        VirtualProtect(&iatThunk->u1.Function, sizeof(void *), oldProt,
                       &oldProt);
        log_line_str("[IAT] patched cabinet.dll -> ", (const char *)imp->Name);
      }
    }
  }
}

static void patch_cabinet_iat(void) {
  HMODULE hCab = LoadLibraryW(L"cabinet.dll");
  if (!hCab) {
    log_line_kv("[IAT] LoadLibraryW(cabinet.dll) failed", GetLastError(), 0, 0);
    return;
  }
  uintptr_t base = (uintptr_t)hCab;
  IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)base;
  if (dos->e_magic != IMAGE_DOS_SIGNATURE)
    return;
  IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(base + dos->e_lfanew);
  if (nt->Signature != IMAGE_NT_SIGNATURE)
    return;

  /* 1. 普通导入表 */
  IMAGE_DATA_DIRECTORY *impDir =
      &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
  if (impDir->VirtualAddress && impDir->Size) {
    IMAGE_IMPORT_DESCRIPTOR *desc =
        (IMAGE_IMPORT_DESCRIPTOR *)(base + impDir->VirtualAddress);
    for (; desc->Name; desc++) {
      IMAGE_THUNK_DATA *origThunk =
          desc->OriginalFirstThunk
              ? (IMAGE_THUNK_DATA *)(base + desc->OriginalFirstThunk)
              : (IMAGE_THUNK_DATA *)(base + desc->FirstThunk);
      IMAGE_THUNK_DATA *iatThunk =
          (IMAGE_THUNK_DATA *)(base + desc->FirstThunk);
      patch_thunk_pair(base, origThunk, iatThunk);
    }
  }

  /* 2. 延迟导入表 */
  IMAGE_DATA_DIRECTORY *dlyDir =
      &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT];
  if (dlyDir->VirtualAddress && dlyDir->Size) {
    MY_DELAYLOAD_DESC *desc =
        (MY_DELAYLOAD_DESC *)(base + dlyDir->VirtualAddress);
    for (; desc->DllNameRVA; desc++) {
      if (!(desc->Attributes & 1))
        continue; /* 只处理现代 RVA 格式 */
      IMAGE_THUNK_DATA *origThunk =
          (IMAGE_THUNK_DATA *)(base + desc->ImportNameTableRVA);
      IMAGE_THUNK_DATA *iatThunk =
          (IMAGE_THUNK_DATA *)(base + desc->ImportAddressTableRVA);
      patch_thunk_pair(base, origThunk, iatThunk);
    }
  }
}

/* ---------------- 签名 / OU / Sleep / 弹窗 Hook ---------------- */

static LONG WINAPI hook_WinVerifyTrust(HWND hwnd, GUID *pgActionID,
                                       LPVOID pWVTData) {
  WINTRUST_DATA *wtd = (WINTRUST_DATA *)pWVTData;
  if (wtd && wtd->dwUnionChoice == WTD_CHOICE_FILE && wtd->pFile &&
      wtd->pFile->pcwszFilePath &&
      wcs_ends_with_i(wtd->pFile->pcwszFilePath, L"bf1_no_drm.exe")) {
    const WCHAR *origPath = wtd->pFile->pcwszFilePath;
    size_t len = my_wcslen(origPath);
    if (len >= 14 && len < MAX_PATH) {
      WCHAR newPath[MAX_PATH];
      size_t prefixLen = len - 14;
      for (size_t i = 0; i < prefixLen; i++)
        newPath[i] = origPath[i];
      const WCHAR rep[] = L"bf1.exe";
      for (size_t i = 0; i <= 7; i++)
        newPath[prefixLen + i] = rep[i];

      WINTRUST_FILE_INFO fileCopy = *wtd->pFile;
      fileCopy.pcwszFilePath = newPath;
      fileCopy.hFile = NULL;

      WINTRUST_DATA wtdCopy = *wtd;
      wtdCopy.pFile = &fileCopy;

      LONG res = orig_WinVerifyTrust(hwnd, pgActionID, &wtdCopy);
      wtd->hWVTStateData = wtdCopy.hWVTStateData;
      log_line_kv("[WVT] redirected bf1_no_drm->bf1.exe", (uint32_t)res,
                  (uint64_t)(uintptr_t)wtd->hWVTStateData, 0);
      return res;
    }
  }
  LONG res = orig_WinVerifyTrust(hwnd, pgActionID, pWVTData);
  log_line_kv("[WVT] passthrough", (uint32_t)res, 0, 0);
  return res;
}

static DWORD WINAPI hook_CertGetNameStringW(PCCERT_CONTEXT pCertContext,
                                            DWORD dwType, DWORD dwFlags,
                                            void *pvTypePara,
                                            LPWSTR pszNameString,
                                            DWORD cchNameString) {
  DWORD ret = 0;
  if (pCertContext) {
    ret = orig_CertGetNameStringW(pCertContext, dwType, dwFlags, pvTypePara,
                                  pszNameString, cchNameString);
  }
  if (dwType == CERT_NAME_ATTR_TYPE && pvTypePara &&
      my_streq((const char *)pvTypePara, szOID_ORGANIZATIONAL_UNIT_NAME)) {
    int patched = 0;
    if (ret <= 1) {
      const WCHAR *fallback =
          (dwFlags & CERT_NAME_ISSUER_FLAG) ? L"www.digicert.com" : L"DICE";
      DWORD needed = (DWORD)my_wcslen(fallback) + 1;
      if (pszNameString && cchNameString > 0) {
        DWORD copyLen = (needed < cchNameString) ? needed : cchNameString;
        for (DWORD i = 0; i + 1 < copyLen; i++)
          pszNameString[i] = fallback[i];
        pszNameString[copyLen - 1] = L'\0';
      }
      ret = needed;
      patched = 1;
    }
    char buf[256];
    char *p = buf, *end = buf + sizeof(buf) - 2;
    p = buf_append_str(p, end, "[CERT] OU flags=");
    p = buf_append_hex(p, end, dwFlags);
    p = buf_append_str(p, end, patched ? " patched=" : " orig=");
    if (pszNameString && cchNameString > 0)
      p = buf_append_wstr(p, end, pszNameString);
    *p++ = '\r';
    *p++ = '\n';
    log_write(buf, (size_t)(p - buf));
  }
  return ret;
}

static void WINAPI hook_Sleep(DWORD dwMilliseconds) {
  if (dwMilliseconds == 1000 && g_modBase) {
    uintptr_t caller = (uintptr_t)__builtin_return_address(0);
    if (caller >= g_modBase && caller < g_modEnd &&
        GetModuleHandleW(L"EAWebKit64.dll") == NULL) {
      if (InterlockedIncrement(&g_stretchedSleeps) <= 15) {
        dwMilliseconds = 2500;
      }
    }
  }
  orig_Sleep(dwMilliseconds);
}

static int WINAPI hook_MessageBoxW(HWND hWnd, LPCWSTR lpText, LPCWSTR lpCaption,
                                   UINT uType) {
  uintptr_t caller = (uintptr_t)__builtin_return_address(0);
  int fromMod = (g_modBase && caller >= g_modBase && caller < g_modEnd);
  char buf[384];
  char *p = buf, *end = buf + sizeof(buf) - 2;
  p = buf_append_str(p, end, "[MsgBoxW] fromMod=");
  p = buf_append_hex(p, end, (uint64_t)fromMod);
  p = buf_append_str(p, end, " type=");
  p = buf_append_hex(p, end, uType);
  p = buf_append_str(p, end, " cap=");
  p = buf_append_wstr(p, end, lpCaption);
  p = buf_append_str(p, end, " txt=");
  p = buf_append_wstr(p, end, lpText);
  *p++ = '\r';
  *p++ = '\n';
  log_write(buf, (size_t)(p - buf));

  if (fromMod && !(uType & MB_ICONERROR)) {
    return IDOK;
  }
  return orig_MessageBoxW(hWnd, lpText, lpCaption, uType);
}

static int WINAPI hook_MessageBoxA(HWND hWnd, LPCSTR lpText, LPCSTR lpCaption,
                                   UINT uType) {
  uintptr_t caller = (uintptr_t)__builtin_return_address(0);
  int fromMod = (g_modBase && caller >= g_modBase && caller < g_modEnd);
  char buf[384];
  char *p = buf, *end = buf + sizeof(buf) - 2;
  p = buf_append_str(p, end, "[MsgBoxA] fromMod=");
  p = buf_append_hex(p, end, (uint64_t)fromMod);
  p = buf_append_str(p, end, " type=");
  p = buf_append_hex(p, end, uType);
  p = buf_append_str(p, end, " cap=");
  p = buf_append_str(p, end, lpCaption);
  p = buf_append_str(p, end, " txt=");
  p = buf_append_str(p, end, lpText);
  *p++ = '\r';
  *p++ = '\n';
  log_write(buf, (size_t)(p - buf));

  if (fromMod && !(uType & MB_ICONERROR)) {
    return IDOK;
  }
  return orig_MessageBoxA(hWnd, lpText, lpCaption, uType);
}

/* ---------------- 初始化与导出转发 ---------------- */

static void record_mod_range(HMODULE hMod) {
  if (!hMod)
    return;
  uintptr_t base = (uintptr_t)hMod;
  IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)base;
  if (dos->e_magic == IMAGE_DOS_SIGNATURE) {
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(base + dos->e_lfanew);
    if (nt->Signature == IMAGE_NT_SIGNATURE) {
      g_modBase = base;
      g_modEnd = base + nt->OptionalHeader.SizeOfImage;
    }
  }
}

static void install_hooks(void) {
  LoadLibraryW(L"wintrust.dll");
  LoadLibraryW(L"crypt32.dll");
  LoadLibraryW(L"user32.dll");

  if (MH_Initialize() != MH_OK) {
    log_line_kv("[INIT] MH_Initialize FAILED", 0, 0, 0);
    return;
  }

  MH_CreateHookApi(L"ntdll.dll", "RtlGetCompressionWorkSpaceSize",
                   &hook_RtlGetCompressionWorkSpaceSize,
                   (LPVOID *)&orig_RtlGetCompressionWorkSpaceSize);
  MH_CreateHookApi(L"ntdll.dll", "RtlDecompressBuffer",
                   &hook_RtlDecompressBuffer,
                   (LPVOID *)&orig_RtlDecompressBuffer);
  MH_CreateHookApi(L"ntdll.dll", "RtlDecompressBufferEx",
                   &hook_RtlDecompressBufferEx,
                   (LPVOID *)&orig_RtlDecompressBufferEx);
  MH_CreateHookApi(L"ntdll.dll", "RtlDecompressBufferEx2",
                   &hook_RtlDecompressBufferEx2,
                   (LPVOID *)&orig_RtlDecompressBufferEx2);

  MH_CreateHookApi(L"wintrust.dll", "WinVerifyTrust", &hook_WinVerifyTrust,
                   (LPVOID *)&orig_WinVerifyTrust);
  MH_CreateHookApi(L"crypt32.dll", "CertGetNameStringW",
                   &hook_CertGetNameStringW,
                   (LPVOID *)&orig_CertGetNameStringW);
  MH_CreateHookApi(L"kernel32.dll", "Sleep", &hook_Sleep,
                   (LPVOID *)&orig_Sleep);
  MH_CreateHookApi(L"user32.dll", "MessageBoxW", &hook_MessageBoxW,
                   (LPVOID *)&orig_MessageBoxW);
  MH_CreateHookApi(L"user32.dll", "MessageBoxA", &hook_MessageBoxA,
                   (LPVOID *)&orig_MessageBoxA);

  MH_EnableHook(MH_ALL_HOOKS);
  patch_cabinet_iat();
  log_line_kv("[INIT] hooks done",
              (uint64_t)(uintptr_t)orig_RtlGetCompressionWorkSpaceSize,
              (uint64_t)(uintptr_t)orig_RtlDecompressBuffer,
              (uint64_t)(uintptr_t)orig_RtlDecompressBufferEx);
}

static void load_real_mod(HINSTANCE hSelf) {
  WCHAR path[MAX_PATH];
  DWORD len = GetModuleFileNameW(hSelf, path, MAX_PATH);
  if (len > 0 && len < MAX_PATH) {
    DWORD i = len;
    while (i > 0 && path[i - 1] != L'\\' && path[i - 1] != L'/')
      i--;
    const WCHAR name[] = L"dinput8_misaka.dll";
    size_t nlen = my_wcslen(name);
    if (i + nlen < MAX_PATH) {
      for (size_t k = 0; k <= nlen; k++)
        path[i + k] = name[k];
      g_realMod = LoadLibraryW(path);
    }
  }
  if (!g_realMod) {
    g_realMod = LoadLibraryW(L"dinput8_misaka.dll");
  }
  DWORD err = g_realMod ? 0 : GetLastError();
  record_mod_range(g_realMod);
  log_line_kv("[INIT] load dinput8_misaka.dll", (uint64_t)(uintptr_t)g_realMod,
              err, g_modEnd - g_modBase);
}

BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved) {
  (void)lpvReserved;
  if (fdwReason == DLL_PROCESS_ATTACH) {
    DisableThreadLibraryCalls(hinstDLL);
    open_log(hinstDLL);
    install_hooks();
    load_real_mod(hinstDLL);
  }
  return TRUE;
}

HRESULT WINAPI Proxy_DirectInput8Create(HINSTANCE hinst, DWORD dwVersion,
                                        const GUID *riidltf, LPVOID *ppvOut,
                                        void *punkOuter) {
  if (g_realMod) {
    PFN_DirectInput8Create fn =
        (PFN_DirectInput8Create)GetProcAddress(g_realMod, "DirectInput8Create");
    if (fn)
      return fn(hinst, dwVersion, riidltf, ppvOut, punkOuter);
  }
  return E_FAIL;
}

HRESULT WINAPI Proxy_DllCanUnloadNow(void) {
  if (g_realMod) {
    PFN_DllCanUnloadNow fn =
        (PFN_DllCanUnloadNow)GetProcAddress(g_realMod, "DllCanUnloadNow");
    if (fn)
      return fn();
  }
  return S_FALSE;
}

HRESULT WINAPI Proxy_DllGetClassObject(const GUID *rclsid, const GUID *riid,
                                       LPVOID *ppv) {
  if (g_realMod) {
    PFN_DllGetClassObject fn =
        (PFN_DllGetClassObject)GetProcAddress(g_realMod, "DllGetClassObject");
    if (fn)
      return fn(rclsid, riid, ppv);
  }
  return CLASS_E_CLASSNOTAVAILABLE;
}

HRESULT WINAPI Proxy_DllRegisterServer(void) {
  if (g_realMod) {
    PFN_DllRegisterServer fn =
        (PFN_DllRegisterServer)GetProcAddress(g_realMod, "DllRegisterServer");
    if (fn)
      return fn();
  }
  return S_OK;
}

HRESULT WINAPI Proxy_DllUnregisterServer(void) {
  if (g_realMod) {
    PFN_DllUnregisterServer fn = (PFN_DllUnregisterServer)GetProcAddress(
        g_realMod, "DllUnregisterServer");
    if (fn)
      return fn();
  }
  return S_OK;
}
