// KeyFile.h

#ifndef ZIP7_INC_KEY_FILE_H
#define ZIP7_INC_KEY_FILE_H

#include "../../../Common/MyCom.h"
#include "../../../Common/MyString.h"
#include "../../../Common/MyTypes.h"

/*
  File key support, compatible with PeaZip:
    finalPassword = Base64(SHA-256(key file content)) + password
  SHA-256 is 32 bytes, so the Base64 digest is always 44 chars (standard
  alphabet, '=' padding) and sits in front of the typed password.
*/

const unsigned kKeyFileDigestSize = 32;

// hashes the key file into digest[32] with SHA-256.
// limit100MiB=true stops after the first 100 MiB (32767-byte chunks),
//   but still hashes the chunk that crosses the limit.
HRESULT LoadKeyFileDigest(const UString &path, bool limit100MiB, Byte digest[kKeyFileDigestSize]);

// just opens the file to check access; the digest is calculated later
// by CKeyFileState::Apply().
bool KeyFile_IsReadable(const UString &path);

// digest holds kKeyFileDigestSize bytes.
// result = Base64(digest) + password
void MergePasswordKeyFile(const UString &password, const Byte digest[kKeyFileDigestSize], UString &result);


// one of these lives in each password callback; Apply() runs right before
// the password goes back to the archive handler.
struct CKeyFileState
{
  UString Spec;         // empty = file key is disabled
  bool Limit100MiB;
  bool DigestValid;
  Byte Digest[kKeyFileDigestSize];

  CKeyFileState(): Limit100MiB(true), DigestValid(false)
  {
    // Digest is copied around with the state, so it has to be initialized
    for (unsigned i = 0; i < kKeyFileDigestSize; i++)
      Digest[i] = 0;
  }

  // with a key file: result = Base64(digest) + password, otherwise just password.
  // the key file also makes the password "defined", even when it is empty.
  HRESULT Apply(const UString &password, bool &defined, UString &result)
  {
    if (Spec.IsEmpty())
    {
      result = password;
      return S_OK;
    }
    if (!DigestValid)
    {
      const HRESULT res = LoadKeyFileDigest(Spec, Limit100MiB, Digest);
      if (res != S_OK)
        return res;
      DigestValid = true;
    }
    MergePasswordKeyFile(password, Digest, result);
    defined = true;
    return S_OK;
  }

  // Apply() + StringToBstr(); used by the ICryptoGetTextPassword/*2 implementations.
  HRESULT ApplyBstr(const UString &password, bool &defined, BSTR *passwordBstr)
  {
    UString result;
    const HRESULT res = Apply(password, defined, result);
    if (res != S_OK)
      return res;
    return StringToBstr(result, passwordBstr);
  }
};

#endif
