// KeyFile.cpp

#include "StdAfx.h"

#include "../../../../C/Sha256.h"

#include "../../../Windows/FileFind.h"
#include "../../../Windows/FileIO.h"

#include "KeyFile.h"

// PeaZip hashes the key file in 32767-byte blocks and stops after the one
// that pushes the total past 100 MiB, so that block is still included.
static const UInt32 kKeyFile_BlockSize = 32767;
static const UInt64 kKeyFile_SizeLimit = (UInt64)100 << 20;

static const char kBase64Chars[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static void Base64Encode(const Byte *data, unsigned size, UString &s)
{
  s.Empty();
  unsigned i = 0;
  for (; i + 3 <= size; i += 3)
  {
    const UInt32 v = ((UInt32)data[i] << 16)
        | ((UInt32)data[i + 1] << 8)
        | (UInt32)data[i + 2];
    s.Add_Char(kBase64Chars[(v >> 18) & 63]);
    s.Add_Char(kBase64Chars[(v >> 12) & 63]);
    s.Add_Char(kBase64Chars[(v >> 6) & 63]);
    s.Add_Char(kBase64Chars[v & 63]);
  }
  const unsigned rem = size - i;
  if (rem == 1)
  {
    const UInt32 v = (UInt32)data[i] << 16;
    s.Add_Char(kBase64Chars[(v >> 18) & 63]);
    s.Add_Char(kBase64Chars[(v >> 12) & 63]);
    s += "==";
  }
  else if (rem == 2)
  {
    const UInt32 v = ((UInt32)data[i] << 16) | ((UInt32)data[i + 1] << 8);
    s.Add_Char(kBase64Chars[(v >> 18) & 63]);
    s.Add_Char(kBase64Chars[(v >> 12) & 63]);
    s.Add_Char(kBase64Chars[(v >> 6) & 63]);
    s.Add_Char('=');
  }
}

bool KeyFile_IsReadable(const UString &path)
{
  // a directory can be opened on POSIX, but it can't be used as a key file
  const FString pathSys = us2fs(path);
  NWindows::NFile::NFind::CFileInfo fi;
  if (!fi.Find(pathSys) || fi.IsDir())
    return false;
  NWindows::NFile::NIO::CInFile file;
  return file.Open(pathSys);
}

HRESULT LoadKeyFileDigest(const UString &path, bool limit100MiB, Byte digest[kKeyFileDigestSize])
{
  // a failed load must not leave an old or uninitialized digest
  memset(digest, 0, kKeyFileDigestSize);

  NWindows::NFile::NIO::CInFile file;
  if (!file.Open(us2fs(path)))
    return GetLastError_noZero_HRESULT();

  CSha256 sha;
  Sha256_Init(&sha);

  Byte buf[kKeyFile_BlockSize];
  UInt64 total = 0;
  HRESULT res = S_OK;
  for (;;)
  {
    size_t processed = 0;
    if (!file.ReadFull(buf, kKeyFile_BlockSize, processed))
    {
      res = GetLastError_noZero_HRESULT();
      break;
    }
    if (processed == 0)
      break;
    Sha256_Update(&sha, buf, processed);
    total += processed;
    if (limit100MiB)
    {
      if (processed < kKeyFile_BlockSize)
        break;
      if (total > kKeyFile_SizeLimit)
        break;
    }
  }
  if (res == S_OK)
    Sha256_Final(&sha, digest);
  // the buffer holds raw key file bytes, and the context holds the hash state
  Z7_memset_0_ARRAY(buf);
  Z7_memset_0_VAR(sha);
  return res;
}

void MergePasswordKeyFile(const UString &password, const Byte digest[kKeyFileDigestSize], UString &result)
{
  Base64Encode(digest, kKeyFileDigestSize, result);
  result += password;
}
