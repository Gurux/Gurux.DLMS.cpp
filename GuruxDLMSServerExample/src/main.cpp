//
// --------------------------------------------------------------------------
//  Gurux Ltd
//
//
//
// Filename:        $HeadURL$
//
// Version:         $Revision$,
//                  $Date$
//                  $Author$
//
// Copyright (c) Gurux Ltd
//
//---------------------------------------------------------------------------
//
//  DESCRIPTION
//
// This file is a part of Gurux Device Framework.
//
// Gurux Device Framework is Open Source software; you can redistribute it
// and/or modify it under the terms of the GNU General Public License
// as published by the Free Software Foundation; version 2 of the License.
// Gurux Device Framework is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.
// See the GNU General Public License for more details.
//
// More information of Gurux products: http://www.gurux.org
//
// This code is licensed under the GNU General Public License v2.
// Full text may be retrieved at http://www.gnu.org/licenses/gpl-2.0.txt
//---------------------------------------------------------------------------
#if defined(_WIN32) || defined(_WIN64)//Windows includes
#include "../include/getopt.h"
#include <tchar.h>
#include <conio.h>
#include <Winsock.h> //Add support for sockets
#include <time.h>
#include <process.h>//Add support for threads
#else //Linux includes.
#include <unistd.h>
#include <pthread.h>
#include <termios.h>
#include <sys/types.h>
#include <sys/socket.h> //Add support for sockets
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <string.h>
#include <sys/time.h>
#include <errno.h>
#endif
#include "../include/GXDLMSServerSN.h"
#include "../include/GXDLMSServerLN.h"
#include "../include/GXDLMSServerSN_47.h"
#include "../include/GXDLMSServerLN_47.h"
#include "../../development/include/GXDLMSAssociationLogicalName.h"
#include "../../development/include/GXDLMSAssociationShortName.h"

#define DLMS_USE_AES_HARDWARE_SECURITY_MODULE
//MIKKO

#ifdef DLMS_USE_AES_HARDWARE_SECURITY_MODULE
#include "../../development/include/GXCryptoKeyParameter.h"
#ifdef _WIN32
#include <openssl/applink.c>
#endif
#include <openssl/evp.h>
/**
* External Hardware Security Module is used to encrypt the data.
*/
int OnCrypto(CGXCryptoKeyParameter& args)
{
    const EVP_CIPHER* cipher = NULL;
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (args.GetSecuritySuite() != DLMS_SECURITY_SUITE_V2)
    {
        cipher = EVP_aes_128_gcm();
    }
    else
    {
        cipher = EVP_aes_256_gcm();
    }
    CGXByteBuffer iv;
    iv.Set(args.GetSystemTitle().GetData(), args.GetSystemTitle().GetSize());
    iv.SetUInt32(args.GetInvocationCounter());
    if (!ctx)
    {
        return DLMS_ERROR_CODE_INVALID_DECIPHERING_ERROR;
    }
    byte* ct = NULL;
    int len = 0;
    CGXByteBuffer data;
    unsigned char tag[12];
    unsigned char expected_tag[12];
    if (args.GetOperation() == DLMS_EHS_OPERATION_GMAC_DECRYPT && args.GetSecurity() != DLMS_SECURITY_ENCRYPTION)
    {
        // Get tag.
        unsigned long size = (int)args.GetEncrypted().GetSize();
        unsigned long pos = args.GetEncrypted().GetPosition();
        args.GetEncrypted().SetPosition(args.GetEncrypted().GetSize() - 12);
        args.GetEncrypted().Get(expected_tag, 12);
        args.GetEncrypted().SetPosition(pos);
        args.GetEncrypted().SetSize(args.GetEncrypted().GetSize() - 12);
    }
    data.SetUInt8(args.GetSecurity() | args.GetSecuritySuite());
    data.Set(args.GetAuthenticationKey().GetData(), args.GetAuthenticationKey().GetSize());
    if (args.GetSecurity() == DLMS_SECURITY_AUTHENTICATION)
    {
        if (args.GetOperation() == DLMS_EHS_OPERATION_GMAC_ENCRYPT)
        {
            data.Set(args.GetPlainText().GetData(), args.GetPlainText().GetSize());
        }
        else
        {
            data.Set(args.GetEncrypted().GetData(), args.GetEncrypted().GetSize());
        }
    }
    if (args.GetOperation() == DLMS_EHS_OPERATION_GMAC_DECRYPT && args.GetSecurity() == DLMS_SECURITY_AUTHENTICATION_ENCRYPTION)
    {
        if (EVP_DecryptInit_ex(ctx, cipher, NULL, NULL, NULL) != 1)
        {
            EVP_CIPHER_CTX_free(ctx);
            return DLMS_ERROR_CODE_INVALID_DECIPHERING_ERROR;
        }
        if (EVP_DecryptInit_ex(ctx, NULL, NULL, args.GetBlockCipherKey().GetData(), iv.GetData()) != 1)
        {
            EVP_CIPHER_CTX_free(ctx);
            return DLMS_ERROR_CODE_INVALID_DECIPHERING_ERROR;
        }
        if (EVP_DecryptUpdate(ctx, NULL, &len, data.GetData(), data.GetSize()) != 1)
        {
            EVP_CIPHER_CTX_free(ctx);
            return DLMS_ERROR_CODE_INVALID_DECIPHERING_ERROR;
        }
        unsigned long size = (int)args.GetEncrypted().GetSize();
        ct = new byte[size];
        if (EVP_DecryptUpdate(ctx, ct, &len, args.GetEncrypted().GetData(), (int)size) != 1)
        {
            EVP_CIPHER_CTX_free(ctx);
            return DLMS_ERROR_CODE_INVALID_DECIPHERING_ERROR;
        }
        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, (int)12, (void*)expected_tag) != 1)
        {
            EVP_CIPHER_CTX_free(ctx);
            return DLMS_ERROR_CODE_INVALID_DECIPHERING_ERROR;
        }
        if (EVP_DecryptFinal_ex(ctx, ct, &len) != 1)
        {
            EVP_CIPHER_CTX_free(ctx);
            return DLMS_ERROR_CODE_INVALID_DECIPHERING_ERROR;
        }
        EVP_CIPHER_CTX_free(ctx);
        args.GetPlainText().Set(ct, args.GetEncrypted().GetSize());
        return DLMS_ERROR_CODE_OK;
    }
    if (EVP_EncryptInit_ex(ctx, cipher, NULL, NULL, NULL) != 1)
    {
        EVP_CIPHER_CTX_free(ctx);
        return DLMS_ERROR_CODE_INVALID_DECIPHERING_ERROR;
    }
    if (EVP_EncryptInit_ex(ctx, NULL, NULL, args.GetBlockCipherKey().GetData(), iv.GetData()) != 1)
    {
        EVP_CIPHER_CTX_free(ctx);
        return DLMS_ERROR_CODE_INVALID_DECIPHERING_ERROR;
    }
    if (EVP_EncryptUpdate(ctx, NULL, &len, data.GetData(), data.GetSize()) != 1)
    {
        EVP_CIPHER_CTX_free(ctx);
        return DLMS_ERROR_CODE_INVALID_DECIPHERING_ERROR;
    }
    // Encrypt the data.
    if (args.GetSecurity() != DLMS_SECURITY_AUTHENTICATION)
    {
        if (args.GetOperation() == DLMS_EHS_OPERATION_GMAC_ENCRYPT)
        {
            ct = new byte[args.GetPlainText().GetSize()];
            if (EVP_EncryptUpdate(ctx, ct, &len, args.GetPlainText().GetData(), args.GetPlainText().GetSize()) != 1)
            {
                EVP_CIPHER_CTX_free(ctx);
                return DLMS_ERROR_CODE_INVALID_DECIPHERING_ERROR;
            }
        }
        else
        {
            unsigned long size = (int)args.GetEncrypted().GetSize();
            ct = new byte[size];
            if (EVP_EncryptUpdate(ctx, ct, &len, args.GetEncrypted().GetData(), size) != 1)
            {
                EVP_CIPHER_CTX_free(ctx);
                return DLMS_ERROR_CODE_INVALID_DECIPHERING_ERROR;
            }
        }
    }
    if (args.GetSecurity() != DLMS_SECURITY_ENCRYPTION)
    {
        //Count tag.
        if (EVP_EncryptFinal_ex(ctx, ct == NULL ? NULL : ct + len, &len) != 1)
        {
            EVP_CIPHER_CTX_free(ctx);
            return DLMS_ERROR_CODE_INVALID_DECIPHERING_ERROR;
        }
        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, (int)12, tag) != 1)
        {
            EVP_CIPHER_CTX_free(ctx);
            return DLMS_ERROR_CODE_INVALID_DECIPHERING_ERROR;
        }
    }
    if (args.GetOperation() == DLMS_EHS_OPERATION_GMAC_ENCRYPT)
    {
        if (args.GetSecurity() == DLMS_SECURITY_AUTHENTICATION)
        {
            args.GetEncrypted().Set(args.GetPlainText().GetData(), args.GetPlainText().GetSize());
            args.GetEncrypted().Set(tag, 12);
        }
        else if (args.GetSecurity() == DLMS_SECURITY_ENCRYPTION)
        {
            args.GetEncrypted().Set(ct, args.GetPlainText().GetSize());
        }
        else if (args.GetSecurity() == DLMS_SECURITY_AUTHENTICATION_ENCRYPTION)
        {
            args.GetEncrypted().Set(ct, args.GetPlainText().GetSize());
            args.GetEncrypted().Set(tag, 12);
        }
    }
    else
    {
        if (args.GetSecurity() == DLMS_SECURITY_AUTHENTICATION)
        {
            args.GetPlainText().Set(args.GetEncrypted().GetData(), args.GetEncrypted().GetSize());
        }
        else if (args.GetSecurity() == DLMS_SECURITY_ENCRYPTION)
        {
            args.GetPlainText().Set(ct, args.GetEncrypted().GetSize());
        }
    }
    if (ct != NULL)
    {
        delete[] ct;
    }
    if (args.GetOperation() == DLMS_EHS_OPERATION_GMAC_DECRYPT)
    {
        // Decrypt the data.
        if (args.GetSecurity() != DLMS_SECURITY_ENCRYPTION)
        {
            if (CRYPTO_memcmp(tag, expected_tag, 12) != 0)
            {
                EVP_CIPHER_CTX_free(ctx);
                args.GetPlainText().Clear();
                return DLMS_ERROR_CODE_INVALID_TAG;
            }
        }
    }
    EVP_CIPHER_CTX_free(ctx);
    return 0;
}

#endif //DLMS_USE_AES_HARDWARE_SECURITY_MODULE


int Start(int port, GX_TRACE_LEVEL trace)
{
    int ret;
    //Create Network media component and start listen events.
    //4059 is Official DLMS port.
    ///////////////////////////////////////////////////////////////////////
    //Create Gurux DLMS server component for Short Name and start listen events.
    CGXDLMSServerSN SNServer(new CGXDLMSAssociationShortName(), new CGXDLMSIecHdlcSetup());
    if ((ret = SNServer.Init(port, trace)) != 0)
    {
        return ret;
    }

    printf("System Title: %s\r\n", SNServer.GetCiphering()->GetSystemTitle().ToHexString().c_str());
    printf("Authentication key: %s\r\n", SNServer.GetCiphering()->GetAuthenticationKey().ToHexString().c_str());
    printf("Block cipher key: %s\r\n", SNServer.GetCiphering()->GetBlockCipherKey().ToHexString().c_str());
  //  printf("Client System title: %s\r\n", SNServer.GetClientSystemTitle().ToHexString().c_str());
    printf("Master key (KEK) title: %s\r\n", SNServer.GetKek().ToHexString().c_str());

    printf("Short Name DLMS Server in port %d.\r\n", port);
    printf("Example connection settings:\n");
    printf("Gurux.DLMS.Client.Example.Net -r sn -h localhost -p %d\n", port);
    printf("----------------------------------------------------------\n");
    ///////////////////////////////////////////////////////////////////////
    //Create Gurux DLMS server component for Short Name and start listen events.
    CGXDLMSServerLN LNServer(new CGXDLMSAssociationLogicalName(), new CGXDLMSIecHdlcSetup());
    if ((ret = LNServer.Init(port + 1, trace)) != 0)
    {
        return ret;
    }
    printf("Logical Name DLMS Server in port %d.\r\n", port + 1);
    printf("Example connection settings:\n");
    printf("GuruxDLMSClientExample -h localhost -p %d\n", port + 1);
    printf("----------------------------------------------------------\n");
    ///////////////////////////////////////////////////////////////////////
    //Create Gurux DLMS server component for Short Name and start listen events.
    CGXDLMSServerSN_47 SN_47Server(new CGXDLMSAssociationShortName(), new CGXDLMSTcpUdpSetup());
    if ((ret = SN_47Server.Init(port + 2, trace)) != 0)
    {
        return ret;
    }
    printf("Short Name DLMS Server with IEC 62056-47 in port %d.\r\n", port + 2);
    printf("Example connection settings:\n");
    printf("GuruxDLMSClientExample -r sn -h localhost -p %d -w\n", port + 2);
    printf("----------------------------------------------------------\n");
    ///////////////////////////////////////////////////////////////////////
    //Create Gurux DLMS server component for Short Name and start listen events.
    CGXDLMSServerLN_47 LN_47Server(new CGXDLMSAssociationLogicalName(), new CGXDLMSTcpUdpSetup());
    if ((ret = LN_47Server.Init(port + 3, trace)) != 0)
    {
        return ret;
    }
    printf("Logical Name DLMS Server with IEC 62056-47 in port %d.\r\n", port + 3);
    printf("Example connection settings:\n");
    printf("GuruxDLMSClientExample -h localhost -p %d -w\n", port + 3);
    printf("----------------------------------------------------------\n");
    printf("Press Enter to close application.\r\n");
    getchar();
    return 0;
}

void ShowHelp()
{
    printf("Gurux DLMS example Server implements four DLMS/COSEM devices.\r\n");
    printf(" -t [Error, Warning, Info, Verbose] Trace messages.\r\n");
    printf(" -p Start port number. Default is 4060.\r\n");
}

#if defined(_WIN32) || defined(_WIN64)//Windows includes
int _tmain(int argc, _TCHAR* argv[])
#else
int main(int argc, char* argv[])
#endif
{
#if defined(_WIN32) || defined(_WIN64)//Windows includes
    strcpy_s(DATAFILE, sizeof(DATAFILE), argv[0]);
#else
    strcpy(DATAFILE, argv[0]);
#endif
#if defined(_WIN32) || defined(_WIN64)//Windows includes
    char *p = _tcsrchr(DATAFILE, '\\');
    *p = '\0';
    strcpy_s(IMAGEFILE, DATAFILE);
    //Add empty file name. This is removed when data is updated.
    strcat_s(IMAGEFILE, "\\empty.bin");
    strcat_s(DATAFILE, "\\data.csv");
#else
    char *p = strrchr(DATAFILE, '/');
    *p = '\0';
    strcpy(IMAGEFILE, DATAFILE);
    //Add empty file name.
    strcat(IMAGEFILE, "/empty.bin");
    strcat(DATAFILE, "/data.csv");
#endif

    int opt, port = 4060;
    GX_TRACE_LEVEL trace = GX_TRACE_LEVEL_INFO;
#if defined(_WIN32) || defined(_WIN64)//Windows includes
    WSADATA wsaData;
    if (WSAStartup(MAKEWORD(2, 2), &wsaData) != 0)
    {
        // Tell the user that we could not find a usable WinSock DLL.
        return 1;
    }
#endif
    while ((opt = getopt(argc, argv, "t:p:")) != -1)
    {
        switch (opt)
        {
        case 't':
            //Trace.
            if (strcmp("Error", optarg) == 0)
                trace = GX_TRACE_LEVEL_ERROR;
            else  if (strcmp("Warning", optarg) == 0)
                trace = GX_TRACE_LEVEL_WARNING;
            else  if (strcmp("Info", optarg) == 0)
                trace = GX_TRACE_LEVEL_INFO;
            else  if (strcmp("Verbose", optarg) == 0)
                trace = GX_TRACE_LEVEL_VERBOSE;
            else  if (strcmp("Off", optarg) == 0)
                trace = GX_TRACE_LEVEL_OFF;
            else
            {
                printf("Invalid trace option '%s'. (Error, Warning, Info, Verbose, Off)", optarg);
                return 1;
            }
            break;
        case 'p':
            //Port.
            port = atoi(optarg);
            break;
        case '?':
        {
            if (optarg[0] == 'p') {
                printf("Missing mandatory port option.\n");
            }
            else if (optarg[0] == 't') {
                printf("Missing mandatory trace option.\n");
            }
            else
            {
                ShowHelp();
                return 1;
            }
        }
        break;
        default:
            ShowHelp();
            return 1;
        }
    }
    Start(port, trace);
#if defined(_WIN32) || defined(_WIN64)//Windows
    WSACleanup();
#if _MSC_VER > 1400
    _CrtDumpMemoryLeaks();
#endif
#endif

    return 0;
}

