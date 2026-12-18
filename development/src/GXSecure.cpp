// --------------------------------------------------------------------------
// Gurux Ltd
//
// Copyright (c) Gurux Ltd.
//
// This file is part of Gurux Device Framework.
//
// Commit: $Format:%H$
// Date:   $Format:%cI$
//
// This software is available under either of the following licenses:
//
// 1. GNU General Public License, version 2 only (GPL-2.0-only).
//    See the LICENSE file included with this distribution.
//
// 2. A commercial license granted by Gurux Ltd under a separate written
//    agreement. Use under this option requires a valid commercial license
//    and is governed by the terms of that agreement.
//
// If you have not obtained a commercial license from Gurux Ltd,
// use of this software is governed by GPL-2.0-only.
//
// Commercial licensing: https://www.gurux.fi/
//
// SPDX-License-Identifier: GPL-2.0-only OR LicenseRef-Gurux-Commercial
// --------------------------------------------------------------------------

#include <stdlib.h> //rand
#include "../include/GXSecure.h"
#include "../include/GXDLMSMd5.h"
#include "../include/GXDLMSSha1.h"
#include "../include/GXDLMSSha256.h"
#include "../include/GXEcdsa.h"
#include "../include/GXRandom.h"

int CGXSecure::GenerateChallenge(
    DLMS_AUTHENTICATION authentication,
    CGXByteBuffer& challenge)
{
    // Retain the 16-byte challenge required by TI devices.
    unsigned char bytes[64];
    unsigned long length = 16;
    if (authentication == DLMS_AUTHENTICATION_HIGH_ECDSA)
    {
        if (!gxSecureRandom(bytes, 1))
        {
            return DLMS_ERROR_CODE_INVALID_PARAMETER;
        }
        length = 32 + (bytes[0] & 31);
    }
    if (!gxSecureRandom(bytes, length))
    {
        return DLMS_ERROR_CODE_INVALID_PARAMETER;
    }
    return challenge.Set(bytes, length);
}

static const unsigned char WRAP_IV[] = { 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6 };
int CGXSecure::EncryptAesKeyWrapping(CGXByteBuffer& data, CGXByteBuffer& kek, CGXByteBuffer& reply)
{
    CGXByteBuffer buf, buf2;
    //unsigned char buf[16] = { 0 };
    unsigned char n, j, i;

    if (kek.GetSize() != 16 || data.GetSize() != 16)
    {
        return DLMS_ERROR_CODE_INVALID_PARAMETER;
    }
    reply.Capacity(24);
    reply.SetSize(24);
    reply.SetPosition(0);
    // Amount of 64-bit blocks.
    n = (unsigned char)(data.GetSize() >> 3);
    memcpy(reply.GetData(), WRAP_IV, 8);
    memcpy(reply.GetData() + 8, data.GetData(), data.GetSize());
    for (j = 0; j != 6; j++)
    {
        for (i = 1; i <= n; i++)
        {
            kek.SetPosition(0);
            buf2.SetSize(0);
            buf2.Set(&kek);
            buf.SetSize(0);
            buf.Set(reply.GetData(), 8);
            buf.Set(reply.GetData() + (8 * i), 8);
            CGXCipher::Aes1Encrypt(buf, 0, buf2);
            unsigned int t = n * j + i;
            for (int k = 1; t != 0; k++)
            {
                unsigned char v = (unsigned char)t;
                buf.GetData()[sizeof(WRAP_IV) - k] ^= v;
                t = (int)((unsigned int)t >> 8);
            }
            memcpy(reply.GetData(), buf.GetData(), 8);
            memcpy(reply.GetData() + (8 * i), buf.GetData() + 8, 8);
        }
    }
    return 0;
}

int CGXSecure::DecryptAesKeyWrapping(CGXByteBuffer& data, CGXByteBuffer& kek, CGXByteBuffer& reply)
{
    unsigned char a[8];
    CGXByteBuffer buf, buf2;
    signed char j, i;
    unsigned char k, v, n;
    unsigned short t;
    // Amount of 64-bit blocks.
    n = (unsigned char)(data.GetSize() >> 3);
    if (kek.GetSize() != 16 || data.GetSize() != 24)
    {
        return DLMS_ERROR_CODE_INVALID_PARAMETER;
    }
    reply.Capacity(16);
    reply.SetSize(16);
    reply.SetPosition(0);
    memcpy(a, data.GetData(), sizeof(WRAP_IV));
    memcpy(reply.GetData(), data.GetData() + sizeof(WRAP_IV), data.GetSize() - sizeof(WRAP_IV));
    if (--n == 0)
    {
        n = 1;
    }
    for (j = 5; j >= 0; j--)
    {
        for (i = n; i >= 1; i--)
        {
            buf2.SetSize(0);
            // AES expands the working key; keep the caller's key and cursor intact.
            buf2.Set(kek.GetData(), kek.GetSize());
            buf.SetSize(0);
            buf.Set(a, sizeof(WRAP_IV));
            buf.Set(reply.GetData() + 8 * (i - 1), 8);
            t = n * j + i;
            for (k = 1; t != 0; k++)
            {
                v = (unsigned char)t;
                buf.GetData()[sizeof(WRAP_IV) - k] ^= v;
                t = (unsigned short)(t >> 8);
            }
            CGXCipher::Aes1Decrypt(buf, buf2);
            memcpy(a, buf.GetData(), 8);
            memcpy(reply.GetData() + 8 * (i - 1), buf.GetData() + 8, 8);
        }
    }
    if (memcmp(a, WRAP_IV, sizeof(WRAP_IV)) != 0)
    {
        reply.SetSize(16);
        return DLMS_ERROR_CODE_FALSE;
    }
    return 0;
}

/**
    * Chipher text.
    *
    * @param auth
    *            Authentication level.
    * @param data
    *            Text to chipher.
    * @param secret
    *            Secret.
    * @return Chiphered text.
    */
int CGXSecure::Secure(
    CGXDLMSSettings& settings,
    CGXCipher* cipher,
    unsigned long ic,
    CGXByteBuffer& data,
    CGXByteBuffer& secret,
    CGXByteBuffer& reply)
{
    int ret = 0, pos;
    reply.Clear();
    if (settings.GetAuthentication() ==
        DLMS_AUTHENTICATION_HIGH)
    {
        CGXByteBuffer s;
        int len = data.GetSize();
        if (len % 16 != 0)
        {
            len += (16 - (data.GetSize() % 16));
        }
        if (secret.GetSize() > data.GetSize())
        {
            len = secret.GetSize();
            if (len % 16 != 0)
            {
                len += (16 - (secret.GetSize() % 16));
            }
        }
        s.Set(secret.GetData(), secret.GetSize());
        s.Zero(s.GetSize(), len - s.GetSize());
        reply.Set(&data);
        reply.Zero(reply.GetSize(), len - reply.GetSize());
        for (pos = 0; pos < len / 16; ++pos)
        {
            CGXCipher::Aes1Encrypt(reply, pos * 16, s);
        }
        return 0;
    }
    // Get server Challenge.
    CGXByteBuffer challenge;
    // Get shared secret
    if (settings.GetAuthentication() == DLMS_AUTHENTICATION_HIGH_ECDSA)
    {
        //Do nothing.
    }
    else if (settings.GetAuthentication() != DLMS_AUTHENTICATION_HIGH_GMAC &&
        settings.GetAuthentication() != DLMS_AUTHENTICATION_HIGH_SHA256)
    {
        challenge.Set(&data);
        challenge.Set(&secret);
    }
    if (settings.GetAuthentication() == DLMS_AUTHENTICATION_HIGH_MD5)
    {
        return CGXDLMSMD5::Encrypt(challenge, reply);
    }
    else if (settings.GetAuthentication() == DLMS_AUTHENTICATION_HIGH_SHA1)
    {
        return CGXDLMSSha1::Encrypt(challenge, reply);
    }
    else if (settings.GetAuthentication() == DLMS_AUTHENTICATION_HIGH_SHA256)
    {
        return CGXDLMSSha256::Hash(secret, reply);
    }
    else if (settings.GetAuthentication() == DLMS_AUTHENTICATION_HIGH_GMAC)
    {
#ifdef DLMS_USE_AES_HARDWARE_SECURITY_MODULE
        CGXByteBuffer& key = cipher->GetBlockCipherKey();
        CGXByteBuffer& auth = cipher->GetAuthenticationKey();
        CGXCryptoKeyParameter args;
            args.SetOperation(DLMS_EHS_OPERATION_GMAC_ENCRYPT);
            args.SetSecurity(DLMS_SECURITY_AUTHENTICATION);
            args.SetSecuritySuite(cipher->GetSecuritySuite());
            args.GetAuthenticationKey().Set(auth.GetData(), auth.GetSize());
            args.GetBlockCipherKey().Set(key.GetData(), key.GetSize());
            args.SetInvocationCounter(ic);
            args.GetSystemTitle().Set(secret.GetData(), secret.GetSize());
            args.GetPlainText().Set(data.GetData(), data.GetSize());
            ret = OnCrypto(args);
            if (ret == 0)
            {
                reply.SetUInt8(DLMS_SECURITY_AUTHENTICATION | cipher->GetSecuritySuite());
                reply.SetUInt32(ic);
                // The last 12 bytes are the GMAC.
                reply.Set(&args.GetEncrypted(), args.GetEncrypted().GetSize() - 12, 12);
            }
#else
        CGXByteBuffer& key = cipher->GetBlockCipherKey();
        ret = cipher->Encrypt(
            cipher->GetSecuritySuite(),
            DLMS_SECURITY_AUTHENTICATION,
            DLMS_COUNT_TYPE_TAG, ic, 0, secret, key, data, true);
        if (ret == 0)
        {
            reply.SetUInt8(DLMS_SECURITY_AUTHENTICATION | cipher->GetSecuritySuite());
            reply.SetUInt32(ic);
            reply.Set(&data);
        }
#endif //DLMS_USE_AES_HARDWARE_SECURITY_MODULE
    }
    else if (settings.GetAuthentication() == DLMS_AUTHENTICATION_HIGH_ECDSA)
    {
        std::pair<CGXPublicKey, CGXPrivateKey>& kp =
            cipher->GetSigningKeyPair();
        CGXPrivateKey& key = kp.second;
        CGXPublicKey& pub = kp.first;
        if (pub.GetRawValue().GetSize() == 0 ||
            key.GetRawValue().GetSize() == 0)
        {
#ifdef _DEBUG
            printf("Invalid signing key pair\n");
#endif //_DEBUG
            return DLMS_ERROR_CODE_INVALID_PARAMETER;
        }
#ifdef _DEBUG
        printf("Private signed key: %s\n", key.ToHex().c_str());
        printf("Public signed key: %s\n", pub.ToHex().c_str());
        printf("encrypted data: %s\n", secret.ToHexString().c_str());
#endif //_DEBUG
        CGXEcdsa sig(key);
        ret = sig.Sign(secret, reply);
    }
    return ret;
}
