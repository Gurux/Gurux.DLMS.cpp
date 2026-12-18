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

#include "../include/GXAPDU.h"
#include "../include/TranslatorSimpleTags.h"
#include "../include/TranslatorStandardTags.h"
#include "../include/GXDLMSConverter.h"

static int GetBerLength(CGXByteBuffer& data, unsigned long& length);

/**
 * Retrieves the string that indicates the level of authentication, if any.
 */
int GetAuthenticationString(
    CGXDLMSSettings& settings,
    CGXByteBuffer& data,
    bool ignoreAcse)
{
    if (settings.GetAuthentication() != DLMS_AUTHENTICATION_NONE ||
        (!ignoreAcse && settings.GetCipher() != NULL && settings.GetCipher()->GetSecurity() != DLMS_SECURITY_NONE))
    {
        // Add sender ACSE-requirements field component.
        data.SetUInt8(BER_TYPE_CONTEXT
            | PDU_TYPE_SENDER_ACSE_REQUIREMENTS);
        data.SetUInt8(2);
        data.SetUInt8(BER_TYPE_BIT_STRING
            | BER_TYPE_OCTET_STRING);
        data.SetUInt8(0x80);
        data.SetUInt8(BER_TYPE_CONTEXT | PDU_TYPE_MECHANISM_NAME);
        // Len
        data.SetUInt8(7);
        // OBJECT IDENTIFIER
        unsigned char p[] = { 0x60, 0x85, 0x74, 0x05, 0x08, 0x02, (unsigned char)settings.GetAuthentication() };
        data.Set(p, 7);
    }
    // If authentication is used.
    if (settings.GetAuthentication() != DLMS_AUTHENTICATION_NONE)
    {
        // Add Calling authentication information.
        CGXByteBuffer* callingAuthenticationValue;
        if (settings.GetAuthentication() == DLMS_AUTHENTICATION_LOW)
        {
            callingAuthenticationValue = &settings.GetPassword();
        }
        else
        {
            callingAuthenticationValue = &settings.GetCtoSChallenge();
        }
        // 0xAC
        data.SetUInt8(BER_TYPE_CONTEXT | BER_TYPE_CONSTRUCTED | PDU_TYPE_CALLING_AUTHENTICATION_VALUE);
        // Len
        GXHelpers::SetObjectCount(2 + callingAuthenticationValue->GetSize(), data);
        // Add authentication information.
        data.SetUInt8(BER_TYPE_CONTEXT);
        // Len.
        GXHelpers::SetObjectCount(callingAuthenticationValue->GetSize(), data);
        if (callingAuthenticationValue->GetSize() != 0)
        {
            data.Set(callingAuthenticationValue->GetData(), callingAuthenticationValue->GetSize());
        }
    }
    return 0;
}

int CGXAPDU::GenerateApplicationContextName(
    CGXDLMSSettings& settings,
    CGXByteBuffer& data,
    CGXCipher* cipher)
{
    //ProtocolVersion
    if (settings.GetProtocolVersion() != NULL)
    {
        data.SetUInt8(BER_TYPE_CONTEXT | PDU_TYPE_PROTOCOL_VERSION);
        data.SetUInt8(2);
        data.SetUInt8((unsigned char)(8 - strlen(settings.GetProtocolVersion())));
        CGXDLMSVariant tmp = settings.GetProtocolVersion();
        GXHelpers::SetBitString(data, tmp, false);
    }
    // Application context name tag
    data.SetUInt8((BER_TYPE_CONTEXT | BER_TYPE_CONSTRUCTED | PDU_TYPE_APPLICATION_CONTEXT_NAME));
    // Len
    data.SetUInt8(0x09);
    data.SetUInt8(BER_TYPE_OBJECT_IDENTIFIER);
    // Len
    data.SetUInt8(0x07);
    bool ciphered = cipher != NULL && cipher->IsCiphered();

    data.SetUInt8(0x60);
    data.SetUInt8(0x85);
    data.SetUInt8(0x74);
    data.SetUInt8(0x5);
    data.SetUInt8(0x8);
    data.SetUInt8(0x1);
    if (settings.GetUseLogicalNameReferencing())
    {
        data.SetUInt8(ciphered ? 3 : 1);
    }
    else
    {
        data.SetUInt8(ciphered ? 4 : 2);
    }
    // Add system title.
    if (!settings.IsServer() &&
        (ciphered ||
            settings.GetAuthentication() == DLMS_AUTHENTICATION_HIGH_GMAC ||
            settings.GetAuthentication() == DLMS_AUTHENTICATION_HIGH_SHA256 ||
            settings.GetAuthentication() == DLMS_AUTHENTICATION_HIGH_ECDSA))
    {
        if (cipher == NULL || cipher->GetSystemTitle().GetSize() == 0)
        {
            return DLMS_ERROR_CODE_INVALID_PARAMETER;
        }
        // Add calling-AP-title
        data.SetUInt8((BER_TYPE_CONTEXT | BER_TYPE_CONSTRUCTED | 6));
        // LEN
        GXHelpers::SetObjectCount(2 + cipher->GetSystemTitle().GetSize(), data);
        data.SetUInt8(BER_TYPE_OCTET_STRING);
        // LEN
        GXHelpers::SetObjectCount(cipher->GetSystemTitle().GetSize(), data);
        data.Set(cipher->GetSystemTitle().GetData(), cipher->GetSystemTitle().GetSize());
        unsigned long len = settings.GetClientPublicKeyCertificate().m_RawData.GetSize();
        if (len != 0)
        {
            //Add calling-AE-qualifier.
            data.SetUInt8(BER_TYPE_CONTEXT | BER_TYPE_CONSTRUCTED | PDU_TYPE_CALLING_AE_QUALIFIER);
            //LEN
            GXHelpers::SetObjectCount(1 + GXHelpers::GetObjectCountSizeInBytes(len) + len, data);
            data.SetUInt8(BER_TYPE_OCTET_STRING);
            //LEN
            GXHelpers::SetObjectCount(len, data);
            data.Set(settings.GetClientPublicKeyCertificate().m_RawData.GetData(), len);
        }
    }
    //Add CallingAEInvocationId.
    if (!settings.IsServer() && settings.GetUserID() != 0 && cipher != NULL && cipher->GetSecurity() != DLMS_SECURITY_NONE)
    {
        data.SetUInt8(BER_TYPE_CONTEXT | BER_TYPE_CONSTRUCTED | PDU_TYPE_CALLING_AE_INVOCATION_ID);
        //LEN
        data.SetUInt8(3);
        data.SetUInt8(BER_TYPE_INTEGER);
        //LEN
        data.SetUInt8(1);
        data.SetUInt8(settings.GetUserID());
    }
    return 0;
}


// Reserved for internal use.
int GetConformanceFromArray(CGXByteBuffer& data, unsigned int& value)
{
    int ret;
    unsigned char v1, v2, v3;
    if ((ret = data.GetUInt8(&v1)) == 0 &&
        (ret = data.GetUInt8(&v2)) == 0 &&
        (ret = data.GetUInt8(&v3)) == 0)
    {
        value = GXHelpers::SwapBits(v1);
        value |= GXHelpers::SwapBits(v2) << 8;
        value |= GXHelpers::SwapBits(v3) << 16;
    }
    return ret;
}

// Reserved for internal use.
int SetConformanceToArray(unsigned int value, CGXByteBuffer& data)
{
    int ret;
    if ((ret = data.SetUInt8(GXHelpers::SwapBits((unsigned char)(value & 0xFF)))) != 0 ||
        (ret = data.SetUInt8(GXHelpers::SwapBits((unsigned char)((value >> 8) & 0xFF)))) != 0 ||
        (ret = data.SetUInt8(GXHelpers::SwapBits((unsigned char)((value >> 16) & 0xFF)))) != 0)
    {

    }
    return ret;
}

/**
 * Generate User information initiate request.
 *
 * @param settings
 *            DLMS settings.
 * @param cipher
 * @param data
 */
int GetInitiateRequest(
    CGXDLMSSettings& settings,
    CGXCipher* /*cipher*/, CGXByteBuffer& data)
{
    // Tag for xDLMS-Initiate request
    data.SetUInt8(DLMS_COMMAND_INITIATE_REQUEST);
    // Usage field for dedicated-key component.
    if (settings.GetCipher() == NULL || settings.GetCipher()->GetDedicatedKey().GetSize() == 0 ||
        settings.GetCipher()->GetSecurity() == DLMS_SECURITY_NONE)
    {
        data.SetUInt8(0x00);
    }
    else
    {
        data.SetUInt8(0x1);
        CGXByteBuffer& dedKey = settings.GetCipher()->GetDedicatedKey();
        GXHelpers::SetObjectCount(dedKey.GetSize(), data);
        data.Set(&dedKey, 0, dedKey.GetSize());
    }
    // encoding of the response-allowed component (bool DEFAULT TRUE)
    // usage flag (FALSE, default value TRUE conveyed)
    data.SetUInt8(0);

    // Usage field of the proposed-quality-of-service component. Not used
    if (settings.GetQualityOfService() == 0)
    {
        data.SetUInt8(0x00);
    }
    else
    {
        data.SetUInt8(0x01);
        data.SetUInt8(settings.GetQualityOfService());
    }
    data.SetUInt8(settings.GetDLMSVersion());
    // Tag for conformance block
    data.SetUInt8(0x5F);
    data.SetUInt8(0x1F);
    // length of the conformance block
    data.SetUInt8(0x04);
    // encoding the number of unused bits in the bit string
    data.SetUInt8(0x00);
    //Add conformance block.
    SetConformanceToArray((unsigned int)settings.GetProposedConformance(), data);
    data.SetUInt16(settings.GetMaxPduSize());
    return 0;
}

int CGXAPDU::GenerateUserInformation(
    CGXDLMSSettings& settings,
    CGXCipher* cipher,
    CGXByteBuffer* encryptedData,
    CGXByteBuffer& data)
{
    int ret;
    data.SetUInt8(BER_TYPE_CONTEXT | BER_TYPE_CONSTRUCTED | PDU_TYPE_USER_INFORMATION);
    if (cipher == NULL || !cipher->IsCiphered())
    {
        // Length for AARQ user field
        data.SetUInt8(0x10);
        // Coding the choice for user-information (Octet STRING, universal)
        data.SetUInt8(BER_TYPE_OCTET_STRING);
        // Length
        data.SetUInt8(0x0E);
        if ((ret = GetInitiateRequest(settings, cipher, data)) != 0)
        {
            return ret;
        }
    }
    else
    {
        if (encryptedData != NULL && encryptedData->GetSize() != 0)
        {
            //Length for AARQ user field
            data.SetUInt8((unsigned char)(4 + encryptedData->GetSize()));
            //Tag
            data.SetUInt8(BER_TYPE_OCTET_STRING);
            data.SetUInt8((unsigned char)(2 + encryptedData->GetSize()));
            //Coding the choice for user-information (Octet STRING, universal)
            data.SetUInt8(DLMS_COMMAND_GLO_INITIATE_REQUEST);
            data.SetUInt8((unsigned char)encryptedData->GetSize());
            data.Set(encryptedData);
        }
        else
        {
            unsigned char cmd = DLMS_COMMAND_GLO_INITIATE_REQUEST;
            CGXByteBuffer crypted;
            CGXByteBuffer& key = cipher->GetBlockCipherKey();
            if ((ret = GetInitiateRequest(settings, cipher, crypted)) != 0)
            {
                return ret;
            }
            if ((ret = cipher->Encrypt(
                cipher->GetSecuritySuite(),
                cipher->GetSecurity(),
                DLMS_COUNT_TYPE_PACKET,
                settings.GetCipher()->GetFrameCounter(),
                cmd,
                cipher->GetSystemTitle(),
                key,
                crypted,
                true)) != 0)
            {
                return ret;
            }
            // Length for AARQ user field
            GXHelpers::SetObjectCount(2 + crypted.GetSize(), data);
            // Coding the choice for user-information (Octet string, universal)
            data.SetUInt8(BER_TYPE_OCTET_STRING);
            GXHelpers::SetObjectCount(crypted.GetSize(), data);
            data.Set(&crypted);
        }
    }
    return 0;
}

#ifndef DLMS_IGNORE_XML_TRANSLATOR
void GetConformance(unsigned long value, CGXDLMSTranslatorStructure* xml)
{
    std::string str;
    unsigned long tmp = 1;
    if (xml->GetOutputType() == DLMS_TRANSLATOR_OUTPUT_TYPE_SIMPLE_XML)
    {
        for (char it = 0; it != 24; ++it)
        {
            if ((tmp & value) != 0)
            {
                CTranslatorSimpleTags::ConformanceToString((DLMS_CONFORMANCE)tmp, str);
                xml->AppendLine(TRANSLATOR_GENERAL_TAGS_CONFORMANCE_BIT, "Name", str);
            }
            tmp = tmp << 1;
        }
    }
    else
    {
        for (char it = 0; it != 24; ++it)
        {
            if ((tmp & value) != 0)
            {
                CTranslatorStandardTags::ConformanceToString((DLMS_CONFORMANCE)tmp, str);
                str.append(" ");
                xml->Append(str);
            }
            tmp = tmp << 1;
        }
    }
}
#endif //DLMS_IGNORE_XML_TRANSLATOR
int CGXAPDU::Parse(bool initiateRequest,
    CGXDLMSSettings& settings,
    CGXCipher* cipher,
    CGXByteBuffer& data,
#ifndef DLMS_IGNORE_XML_TRANSLATOR
    CGXDLMSTranslatorStructure* xml,
#endif //DLMS_IGNORE_XML_TRANSLATOR
    unsigned char tag)
{
    int ret;
    unsigned char ch, len;
    std::string str;
    bool response = tag == DLMS_COMMAND_INITIATE_RESPONSE;
    if (response)
    {
#ifndef DLMS_IGNORE_XML_TRANSLATOR
        if (xml != NULL)
        {
            xml->AppendStartTag(DLMS_COMMAND_INITIATE_RESPONSE);
        }
#endif //DLMS_IGNORE_XML_TRANSLATOR
        // Optional usage field of the negotiated quality of service
        // component
        if ((ret = data.GetUInt8(&tag)) != 0)
        {
            return ret;
        }
        if (tag != 0)
        {
            if ((ret = data.GetUInt8(&tag)) != 0)
            {
                return ret;
            }
            settings.SetQualityOfService(tag);
#ifndef DLMS_IGNORE_XML_TRANSLATOR
            if (xml != NULL)
            {
                //NegotiatedQualityOfService
                std::string str;
                xml->IntegerToHex((long)tag, 2, str);
                xml->AppendLine(TRANSLATOR_GENERAL_TAGS_NEGOTIATED_QUALITY_OF_SERVICE, "", str);
            }
#endif //DLMS_IGNORE_XML_TRANSLATOR
        }
    }
    else if (tag == DLMS_COMMAND_INITIATE_REQUEST)
    {
#ifndef DLMS_IGNORE_XML_TRANSLATOR
        if (xml != NULL)
        {
            xml->AppendStartTag(DLMS_COMMAND_INITIATE_REQUEST);
        }
#endif //DLMS_IGNORE_XML_TRANSLATOR
        //Optional usage field of dedicated key.
        if ((ret = data.GetUInt8(&tag)) != 0)
        {
            return ret;
        }
        if (tag != 0)
        {
            unsigned long keyLength;
            if ((ret = GetBerLength(data, keyLength)) != 0)
            {
                return ret;
            }
            if (cipher == NULL || cipher->GetSecurity() != DLMS_SECURITY_AUTHENTICATION_ENCRYPTION ||
                keyLength != (cipher->GetSecuritySuite() == DLMS_SECURITY_SUITE_V2 ? 32u : 16u))
            {
                return DLMS_ERROR_CODE_INVALID_PARAMETER;
            }
            CGXByteBuffer tmp;
            if ((ret = tmp.Set(data.GetData() + data.GetPosition(), keyLength)) != 0)
            {
                return ret;
            }
            data.SetPosition(data.GetPosition() + keyLength);
            if (settings.GetCipher() != NULL)
            {
                settings.GetCipher()->SetDedicatedKey(tmp);
            }
#ifndef DLMS_IGNORE_XML_TRANSLATOR
            if (xml != NULL)
            {
                str = tmp.ToHexString(false);
                xml->AppendLine(TRANSLATOR_GENERAL_TAGS_DEDICATED_KEY, "", str);
            }
#endif //DLMS_IGNORE_XML_TRANSLATOR
        }
        else if (settings.GetCipher() != NULL)
        {
            settings.GetCipher()->GetDedicatedKey().Clear();
        }
        // Optional usage field of the negotiated quality of service
        // component
        if ((ret = data.GetUInt8(&tag)) != 0)
        {
            return ret;
        }
        if (tag != 0)
        {
            if ((ret = data.GetUInt8(&tag)) != 0)
            {
                return ret;
            }
            settings.SetQualityOfService(tag);
#ifndef DLMS_IGNORE_XML_TRANSLATOR
            if (xml != NULL && (initiateRequest || xml->GetOutputType() == DLMS_TRANSLATOR_OUTPUT_TYPE_SIMPLE_XML))
            {
                xml->IntegerToHex((long)tag, 2, str);
                xml->AppendLine(TRANSLATOR_GENERAL_TAGS_PROPOSED_QUALITY_OF_SERVICE, "", str);
            }
#endif //DLMS_IGNORE_XML_TRANSLATOR
        }
        else
        {
#ifndef DLMS_IGNORE_XML_TRANSLATOR
            if (xml != NULL && xml->GetOutputType() == DLMS_TRANSLATOR_OUTPUT_TYPE_STANDARD_XML)
            {
                str = "true";
                xml->AppendLine(TRANSLATOR_GENERAL_TAGS_RESPONSE_ALLOWED, "", str);
            }
#endif //DLMS_IGNORE_XML_TRANSLATOR
        }
        // Optional usage field of the proposed quality of service component
        if ((ret = data.GetUInt8(&tag)) != 0)
        {
            return ret;
        }
        // Skip if used.
        if (tag != 0)
        {
            if ((ret = data.GetUInt8(&len)) != 0)
            {
                return ret;
            }
            settings.SetQualityOfService(len);
#ifndef DLMS_IGNORE_XML_TRANSLATOR
            if (xml != NULL && xml->GetOutputType() == DLMS_TRANSLATOR_OUTPUT_TYPE_SIMPLE_XML)
            {
                xml->IntegerToHex((long)len, 2, str);
                xml->AppendLine(TRANSLATOR_GENERAL_TAGS_PROPOSED_QUALITY_OF_SERVICE, "", str);
            }
#endif //DLMS_IGNORE_XML_TRANSLATOR
        }
    }
    else if (tag == DLMS_COMMAND_CONFIRMED_SERVICE_ERROR)
    {
#ifndef DLMS_IGNORE_XML_TRANSLATOR
        if (xml != NULL)
        {
            xml->AppendStartTag(DLMS_COMMAND_CONFIRMED_SERVICE_ERROR);
            if (xml->GetOutputType() == DLMS_TRANSLATOR_OUTPUT_TYPE_STANDARD_XML)
            {
                if ((ret = data.GetUInt8(&ch)) != 0)
                {
                    return ret;
                }
                xml->AppendStartTag(DLMS_TRANSLATOR_TAGS_INITIATE_ERROR);
                if ((ret = data.GetUInt8(&ch)) != 0)
                {
                    return ret;
                }
                DLMS_SERVICE_ERROR type = (DLMS_SERVICE_ERROR)ch;
                std::string str = CTranslatorStandardTags::ServiceErrorToString(type);
                if ((ret = data.GetUInt8(&ch)) != 0)
                {
                    return ret;
                }
                std::string value = CTranslatorStandardTags::GetServiceErrorValue(type, ch);
                xml->AppendLine("x:" + str, "", value);
                xml->AppendEndTag(DLMS_TRANSLATOR_TAGS_INITIATE_ERROR);
            }
            else
            {
                if ((ret = data.GetUInt8(&ch)) != 0)
                {
                    return ret;
                }
                xml->IntegerToHex((long)ch, 2, str);
                xml->AppendLine(DLMS_TRANSLATOR_TAGS_SERVICE, "", str);
                if ((ret = data.GetUInt8(&ch)) != 0)
                {
                    return ret;
                }
                DLMS_SERVICE_ERROR type = (DLMS_SERVICE_ERROR)ch;
                xml->AppendStartTag(DLMS_TRANSLATOR_TAGS_SERVICE_ERROR);
                if ((ret = data.GetUInt8(&ch)) != 0)
                {
                    return ret;
                }
                std::string str1 = CTranslatorSimpleTags::ServiceErrorToString(type);
                str = CTranslatorSimpleTags::GetServiceErrorValue(type, ch);
                xml->AppendLine(str1, "", str);
                xml->AppendEndTag(DLMS_TRANSLATOR_TAGS_SERVICE_ERROR);
            }
            xml->AppendEndTag(DLMS_COMMAND_CONFIRMED_SERVICE_ERROR);
            return 0;
        }
#endif //DLMS_IGNORE_XML_TRANSLATOR
        if ((ret = data.GetUInt8(&ch)) != 0)
        {
            return ret;
        }
        DLMS_CONFIRMED_SERVICE_ERROR service = (DLMS_CONFIRMED_SERVICE_ERROR)ch;
        if ((ret = data.GetUInt8(&ch)) != 0)
        {
            return ret;
        }
        DLMS_SERVICE_ERROR type = (DLMS_SERVICE_ERROR)ch;
        if ((ret = data.GetUInt8(&ch)) != 0)
        {
            return ret;
        }
        return service << 16 | type << 8 | ch;
    }
    else
    {
#ifndef DLMS_IGNORE_XML_TRANSLATOR
        if (xml != NULL)
        {
            xml->AppendComment("Error: Failed to decrypt data.");
            data.SetPosition(data.GetSize());
            return 0;
        }
#endif //DLMS_IGNORE_XML_TRANSLATOR
        return DLMS_ERROR_CODE_INVALID_TAG;
    }
    // Get DLMS version number.
    if (!response)
    {
        if ((ret = data.GetUInt8(&ch)) != 0)
        {
            return ret;
        }
        settings.SetDLMSVersion(ch);
        //ProposedDlmsVersionNumber
#ifndef DLMS_IGNORE_XML_TRANSLATOR
        if (xml != NULL && (initiateRequest || xml->GetOutputType() == DLMS_TRANSLATOR_OUTPUT_TYPE_SIMPLE_XML))
        {
            xml->IntegerToHex((long)ch, 2, str);
            xml->AppendLine(TRANSLATOR_GENERAL_TAGS_PROPOSED_DLMS_VERSION_NUMBER, "", str);
        }
#endif //DLMS_IGNORE_XML_TRANSLATOR
    }
    else
    {
        if ((ret = data.GetUInt8(&ch)) != 0)
        {
            return ret;
        }
#ifndef DLMS_IGNORE_XML_TRANSLATOR
        if (xml != NULL && (initiateRequest || xml->GetOutputType() == DLMS_TRANSLATOR_OUTPUT_TYPE_SIMPLE_XML))
        {
            xml->IntegerToHex((long)ch, 2, str);
            xml->AppendLine(TRANSLATOR_GENERAL_TAGS_NEGOTIATED_DLMS_VERSION_NUMBER, "", str);
        }
        else
#endif //DLMS_IGNORE_XML_TRANSLATOR
            if (ch != 6)
            {
                //Invalid DLMS version number.
                return DLMS_ERROR_CODE_INVALID_VERSION_NUMBER;
            }
    }

    // Tag for conformance block
    if ((ret = data.GetUInt8(&tag)) != 0)
    {
        return ret;
    }
    if (tag != 0x5F)
    {
        return DLMS_ERROR_CODE_INVALID_TAG;
    }
    // Old Way...
    if ((ret = data.GetUInt8(data.GetPosition(), &tag)) != 0)
    {
        return ret;
    }
    if (tag == 0x1F)
    {
        data.SetPosition(data.GetPosition() + 1);
    }
    unsigned long conformanceLength;
    if ((ret = GetBerLength(data, conformanceLength)) != 0)
    {
        return ret;
    }
    if (conformanceLength != 4)
    {
        return DLMS_ERROR_CODE_INVALID_PARAMETER;
    }
    // The number of unused bits in the bit string.
    if ((ret = data.GetUInt8(&tag)) != 0)
    {
        return ret;
    }
    if (tag != 0)
    {
        return DLMS_ERROR_CODE_INVALID_PARAMETER;
    }
    unsigned short pduSize;
    unsigned int v;
    if ((ret = GetConformanceFromArray(data, v)) != 0)
    {
        return ret;
    }
    if (settings.IsServer())
    {
#ifndef DLMS_IGNORE_XML_TRANSLATOR
        if (xml != NULL)
        {
            xml->AppendStartTag(TRANSLATOR_GENERAL_TAGS_PROPOSED_CONFORMANCE);
            GetConformance(v, xml);
        }
        else
#endif //DLMS_IGNORE_XML_TRANSLATOR
        {
            v &= settings.GetProposedConformance();
            settings.SetNegotiatedConformance((DLMS_CONFORMANCE)v);
        }
    }
    else
    {
#ifndef DLMS_IGNORE_XML_TRANSLATOR
        if (xml != NULL)
        {
            xml->AppendStartTag(TRANSLATOR_GENERAL_TAGS_NEGOTIATED_CONFORMANCE);
            GetConformance(v, xml);
        }
#endif //DLMS_IGNORE_XML_TRANSLATOR
        settings.SetNegotiatedConformance((DLMS_CONFORMANCE)v);
    }

    if (!response)
    {
        if ((ret = data.GetUInt16(&pduSize)) != 0)
        {
            return ret;
        }
        settings.SetMaxReceivePDUSize(pduSize);
#ifndef DLMS_IGNORE_XML_TRANSLATOR
        if (xml != NULL)
        {
            // ProposedConformance closing
            if (xml->GetOutputType() == DLMS_TRANSLATOR_OUTPUT_TYPE_SIMPLE_XML)
            {
                xml->AppendEndTag(TRANSLATOR_GENERAL_TAGS_PROPOSED_CONFORMANCE);
            }
            else if (initiateRequest)
            {
                xml->Append(TRANSLATOR_GENERAL_TAGS_PROPOSED_CONFORMANCE, false);
            }
            // ProposedMaxPduSize
            xml->IntegerToHex((long)pduSize, 4, str);
            xml->AppendLine(TRANSLATOR_GENERAL_TAGS_PROPOSED_MAX_PDU_SIZE, "", str);
        }
#endif //DLMS_IGNORE_XML_TRANSLATOR
        //If client asks too high PDU.
        if (pduSize > settings.GetMaxServerPDUSize())
        {
            settings.SetMaxReceivePDUSize(settings.GetMaxServerPDUSize());
        }
    }
    else
    {
        if ((ret = data.GetUInt16(&pduSize)) != 0)
        {
            return ret;
        }
        settings.SetMaxReceivePDUSize(pduSize);
#ifndef DLMS_IGNORE_XML_TRANSLATOR
        if (xml != NULL)
        {
            // NegotiatedConformance closing
            if (xml->GetOutputType() == DLMS_TRANSLATOR_OUTPUT_TYPE_SIMPLE_XML)
            {
                xml->AppendEndTag(TRANSLATOR_GENERAL_TAGS_NEGOTIATED_CONFORMANCE);
            }
            else if (initiateRequest)
            {
                xml->Append(TRANSLATOR_GENERAL_TAGS_NEGOTIATED_CONFORMANCE, false);
            }
            // NegotiatedMaxPduSize
            xml->IntegerToHex((long)pduSize, 4, str);
            xml->AppendLine(TRANSLATOR_GENERAL_TAGS_NEGOTIATED_MAX_PDU_SIZE, "", str);
        }
#endif //DLMS_IGNORE_XML_TRANSLATOR
    }
    if (response)
    {
        // VAA Name
        unsigned short vaa;
        if ((ret = data.GetUInt16(&vaa)) != 0)
        {
            return ret;
        }
#ifndef DLMS_IGNORE_XML_TRANSLATOR
        if (xml != NULL)
        {
            if (initiateRequest || xml->GetOutputType() == DLMS_TRANSLATOR_OUTPUT_TYPE_SIMPLE_XML)
            {
                xml->IntegerToHex((long)vaa, 4, str);
                xml->AppendLine(TRANSLATOR_GENERAL_TAGS_VAA_NAME, "", str);
            }
            // Standalone XML translation has no negotiated referencing mode.
            if (initiateRequest)
            {
                settings.SetUseLogicalNameReferencing(vaa == 0x0007);
            }
        }
#endif //DLMS_IGNORE_XML_TRANSLATOR
        if (vaa == 0x0007)
        {
            // If LN
            if (!settings.GetUseLogicalNameReferencing())
            {
                //Invalid VAA.
                return DLMS_ERROR_CODE_INVALID_PARAMETER;
            }
        }
        else if (vaa == 0xFA00)
        {
            // If SN
            if (settings.GetUseLogicalNameReferencing())
            {
                //Invalid VAA.
                return DLMS_ERROR_CODE_INVALID_PARAMETER;
            }
        }
        else
        {
            // Unknown VAA.
            return DLMS_ERROR_CODE_INVALID_PARAMETER;
        }
#ifndef DLMS_IGNORE_XML_TRANSLATOR
        if (xml != NULL)
        {
            xml->AppendEndTag(DLMS_COMMAND_INITIATE_RESPONSE);
        }
#endif //DLMS_IGNORE_XML_TRANSLATOR
    }
#ifndef DLMS_IGNORE_XML_TRANSLATOR
    else if (xml != NULL)
    {
        xml->AppendEndTag(DLMS_COMMAND_INITIATE_REQUEST);
    }
#endif //DLMS_IGNORE_XML_TRANSLATOR
    return 0;
}

int CGXAPDU::ParseInitiate(
    bool initiateRequest,
    CGXDLMSSettings& settings,
    CGXCipher* cipher,
    CGXByteBuffer& data
#ifndef DLMS_IGNORE_XML_TRANSLATOR
    , CGXDLMSTranslatorStructure* xml
#endif //DLMS_IGNORE_XML_TRANSLATOR
)
{
    int ret;
#ifndef DLMS_IGNORE_XML_TRANSLATOR
    int originalPos;
    unsigned long cnt;
    unsigned char tag1;
#endif //DLMS_IGNORE_XML_TRANSLATOR
    unsigned char tag;
    CGXByteBuffer encrypted;
    // Tag for xDLMS-Initate.response
    if ((ret = data.GetUInt8(&tag)) != 0)
    {
        return ret;
    }
    if (tag == DLMS_COMMAND_GLO_INITIATE_RESPONSE ||
        tag == DLMS_COMMAND_GLO_INITIATE_REQUEST ||
        tag == DLMS_COMMAND_DED_INITIATE_RESPONSE ||
        tag == DLMS_COMMAND_DED_INITIATE_REQUEST ||
        tag == DLMS_COMMAND_GENERAL_GLO_CIPHERING ||
        tag == DLMS_COMMAND_GENERAL_DED_CIPHERING)
    {
#ifndef DLMS_IGNORE_XML_TRANSLATOR
        if (xml != NULL)
        {
            std::string str;
            originalPos = data.GetPosition();
            CGXByteBuffer st;
            if (tag == DLMS_COMMAND_GENERAL_GLO_CIPHERING ||
                tag == DLMS_COMMAND_GENERAL_DED_CIPHERING)
            {
                if ((ret = GXHelpers::GetObjectCount(data, cnt)) != 0)
                {
                    return ret;
                }
                st.Set(&data, data.GetPosition(), cnt);
            }
            else
            {
                st = settings.GetSourceSystemTitle();
            }
            if ((ret = GXHelpers::GetObjectCount(data, cnt)) != 0)
            {
                return ret;
            }
            encrypted.Set(&data, data.GetPosition(), data.Available());
            if (cipher != NULL && xml->GetComments())
            {
                int pos = xml->GetXmlLength();
                data.SetPosition(originalPos - 1);
                DLMS_SECURITY security = DLMS_SECURITY_NONE;
                DLMS_SECURITY_SUITE suite;
                uint64_t invocationCounter;
                if ((ret = cipher->Decrypt(st,
                    settings.GetCipher()->GetBlockCipherKey(),
                    data, security, suite, invocationCounter)) != 0)
                {
                    return ret;
                }
                cipher->SetSecurity(security);
                if ((ret = data.GetUInt8(&tag1)) != 0)
                {
                    return ret;
                }
                xml->StartComment("Decrypted data:");
                str = "Security: ";
                str.append(CGXDLMSConverter::ToString(security));
                xml->AppendLine(str);
                if (Parse(initiateRequest, settings, cipher, data, xml, tag1) == 0)
                {
                    xml->EndComment();
                }
                else
                {
                    // It's OK if this fails.
                    xml->SetXmlLength(pos);
                }
            }
            str = encrypted.ToHexString(false);
            xml->AppendLine(tag, "", str);
            return 0;
        }
#endif //DLMS_IGNORE_XML_TRANSLATOR
        if (cipher == NULL || settings.GetCipher() == NULL)
        {
            return DLMS_ERROR_CODE_INVALID_PARAMETER;
        }
        data.SetPosition(data.GetPosition() - 1);
        DLMS_SECURITY security = DLMS_SECURITY_NONE;
        DLMS_SECURITY_SUITE suite;
        uint64_t invocationCounter;
        if ((ret = cipher->Decrypt(settings.GetSourceSystemTitle(),
            settings.GetCipher()->GetBlockCipherKey(), data, security, suite, invocationCounter)) != 0)
        {
            return ret;
        }
        if (settings.GetExpectedSecurityPolicy() != 0xFF && security != settings.GetExpectedSecurityPolicy())
        {
            return DLMS_ERROR_CODE_INVALID_DECIPHERING_ERROR;
        }
        if (settings.GetExpectedSecuritySuite() != 0xFF && suite != settings.GetExpectedSecuritySuite())
        {
            return DLMS_ERROR_CODE_INVALID_SECURITY_SUITE;
        }
        if (settings.GetExpectedInvocationCounter() != 0)
        {
            if (invocationCounter < settings.GetExpectedInvocationCounter() ||
                invocationCounter >= 0xFFFFFFFFUL)
            {
                return DLMS_ERROR_CODE_INVOCATION_COUNTER_TOO_SMALL;
            }
            settings.SetExpectedInvocationCounter(1 + invocationCounter);
        }
        cipher->SetSecurity(security);
        cipher->SetSecuritySuite(suite);
        if ((ret = data.GetUInt8(&tag)) != 0)
        {
            return ret;
        }
    }
    return Parse(initiateRequest,
        settings,
        cipher,
        data,
#ifndef DLMS_IGNORE_XML_TRANSLATOR
        xml,
#endif //DLMS_IGNORE_XML_TRANSLATOR
        tag);
}

// Association BER uses definite lengths only. Check availability before any
// component handler copies data or advances the buffer position.
static int GetBerLength(CGXByteBuffer& data, unsigned long& length)
{
    unsigned char value;
    int ret = data.GetUInt8(&value);
    if (ret != 0)
    {
        return ret;
    }
    if (value == 0x80)
    {
        return DLMS_ERROR_CODE_INVALID_PARAMETER;
    }
    if (value < 0x80)
    {
        length = value;
    }
    else
    {
        unsigned char count = value & 0x7F;
        if (count > sizeof(unsigned long))
        {
            return DLMS_ERROR_CODE_INVALID_PARAMETER;
        }
        length = 0;
        while (count-- != 0)
        {
            if ((ret = data.GetUInt8(&value)) != 0)
            {
                return ret;
            }
            length = (length << 8) | value;
        }
    }
    return length <= data.Available() ? 0 : DLMS_ERROR_CODE_OUTOFMEMORY;
}

static int ValidateComponents(CGXByteBuffer& data, unsigned long end, unsigned char depth)
{
    if (depth > 8)
    {
        return DLMS_ERROR_CODE_INVALID_PARAMETER;
    }
    while (data.GetPosition() < end)
    {
        unsigned char tag;
        unsigned long length;
        int ret;
        if ((ret = data.GetUInt8(&tag)) != 0 ||
            (ret = GetBerLength(data, length)) != 0)
        {
            return ret;
        }
        if (data.GetPosition() > end || length > end - data.GetPosition())
        {
            return DLMS_ERROR_CODE_INVALID_PARAMETER;
        }
        unsigned long next = data.GetPosition() + length;
        if ((tag & BER_TYPE_CONSTRUCTED) != 0 && tag != 0xBE &&
            (ret = ValidateComponents(data, next, depth + 1)) != 0)
        {
            return ret;
        }
        data.SetPosition(next);
    }
    return 0;
}

// A constructed association field contains exactly one tagged value.
static int GetAssociationField(CGXByteBuffer& data, unsigned char& tag, unsigned long& length)
{
    unsigned long outerLength;
    int ret = GetBerLength(data, outerLength);
    if (ret != 0)
    {
        return ret;
    }
    unsigned long end = data.GetPosition() + outerLength;
    if ((ret = data.GetUInt8(&tag)) != 0 ||
        (ret = GetBerLength(data, length)) != 0)
    {
        return ret;
    }
    return data.GetPosition() <= end && length == end - data.GetPosition()
        ? 0 : DLMS_ERROR_CODE_INVALID_PARAMETER;
}

static int GetAssociationInteger(CGXByteBuffer& data, unsigned char& value)
{
    unsigned char tag;
    unsigned long length;
    int ret = GetAssociationField(data, tag, length);
    if (ret != 0)
    {
        return ret;
    }
    if (tag != BER_TYPE_INTEGER || length != 1)
    {
        return DLMS_ERROR_CODE_INVALID_TAG;
    }
    return data.GetUInt8(&value);
}

static int ReadAssociationValue(CGXByteBuffer& data, CGXByteBuffer& value, unsigned long length)
{
    if (length > data.Available())
    {
        return DLMS_ERROR_CODE_OUTOFMEMORY;
    }
    int ret = value.Set(data.GetData() + data.GetPosition(), length);
    if (ret == 0)
    {
        data.SetPosition(data.GetPosition() + length);
    }
    return ret;
}

/**
 * Parse User Information from PDU.
 */
int CGXAPDU::ParseUserInformation(
    CGXDLMSSettings& settings,
    CGXCipher* cipher,
    CGXByteBuffer& data
#ifndef DLMS_IGNORE_XML_TRANSLATOR
    , CGXDLMSTranslatorStructure* xml
#endif //DLMS_IGNORE_XML_TRANSLATOR
)
{
    int ret;
    unsigned char tag;
    unsigned long len;
    if ((ret = GetAssociationField(data, tag, len)) != 0)
    {
        return ret;
    }
    if (tag != 0x4)
    {
        return DLMS_ERROR_CODE_INVALID_TAG;
    }
#ifndef DLMS_IGNORE_XML_TRANSLATOR
    if (xml != NULL && xml->GetOutputType() == DLMS_TRANSLATOR_OUTPUT_TYPE_STANDARD_XML)
    {
        std::string str = data.ToHexString(data.GetPosition(), len, false);
        xml->AppendLine(DLMS_COMMAND_INITIATE_REQUEST, "", str);
        data.SetPosition(data.GetPosition() + len);
        return 0;
    }
#endif //DLMS_IGNORE_XML_TRANSLATOR
    // Ciphering may replace its input buffer. Keep it bounded to this field.
    CGXByteBuffer information;
    if ((ret = ReadAssociationValue(data, information, len)) != 0)
    {
        return ret;
    }
    ret = ParseInitiate(false,
        settings,
        cipher,
        information
#ifndef DLMS_IGNORE_XML_TRANSLATOR
        , xml
#endif //DLMS_IGNORE_XML_TRANSLATOR
    );
    if (ret == 0 && information.Available() != 0)
    {
        return DLMS_ERROR_CODE_INVALID_PARAMETER;
    }
    return ret;
}

/**
 * Parse application context name.
 *
 * @param settings
 *            DLMS settings.
 * @param buff
 *            Received data.
 */
int ParseApplicationContextName(
    CGXDLMSSettings& settings,
    CGXByteBuffer& buff
#ifndef DLMS_IGNORE_XML_TRANSLATOR
    , CGXDLMSTranslatorStructure* xml
#endif //DLMS_IGNORE_XML_TRANSLATOR
)
{
    int ret;
    unsigned char ch, name;
    unsigned long len;
    if ((ret = GetAssociationField(buff, ch, len)) != 0)
    {
        return ret;
    }
    if (ch != 0x6 || len != 7)
    {
        //Encoding failed. Not an Object ID.
        return DLMS_ERROR_CODE_INVALID_PARAMETER;
    }
    if (settings.IsServer() && settings.GetCipher() != NULL)
    {
        settings.GetCipher()->SetSecurity(DLMS_SECURITY_NONE);
    }
    if ((ret = buff.GetUInt8(&ch)) != 0)
    {
        return ret;
    }
    if (ch != 0x60)
    {
        return DLMS_ERROR_CODE_INVALID_PARAMETER;
    }
    if ((ret = buff.GetUInt8(&ch)) != 0)
    {
        return ret;
    }
    if (ch != 0x85)
    {
        return DLMS_ERROR_CODE_INVALID_PARAMETER;
    }
    if ((ret = buff.GetUInt8(&ch)) != 0)
    {
        return ret;
    }
    if (ch != 0x74)
    {
        return DLMS_ERROR_CODE_INVALID_PARAMETER;
    }
    if ((ret = buff.GetUInt8(&ch)) != 0)
    {
        return ret;
    }
    if (ch != 0x5)
    {
        return DLMS_ERROR_CODE_INVALID_PARAMETER;
    }
    if ((ret = buff.GetUInt8(&ch)) != 0)
    {
        return ret;
    }
    if (ch != 0x8)
    {
        return DLMS_ERROR_CODE_INVALID_PARAMETER;
    }
    if ((ret = buff.GetUInt8(&ch)) != 0)
    {
        return ret;
    }
    if (ch != 0x1)
    {
        return DLMS_ERROR_CODE_INVALID_PARAMETER;
    }

    if ((ret = buff.GetUInt8(&name)) != 0)
    {
        return ret;
    }
#ifndef DLMS_IGNORE_XML_TRANSLATOR
    if (xml != NULL)
    {
        std::string str;
        settings.SetUseLogicalNameReferencing(name == 1 || name == 3);
        if (xml->GetOutputType() == DLMS_TRANSLATOR_OUTPUT_TYPE_SIMPLE_XML)
        {
            if (name == 1)
            {
                str = "LN";
            }
            else if (name == 2)
            {
                str = "SN";
            }
            else if (name == 3)
            {
                str = "LN_WITH_CIPHERING";
            }
            else if (name == 4)
            {
                str = "SN_WITH_CIPHERING";
            }
        }
        else
        {
            str = GXHelpers::IntToString(name);
        }
        xml->AppendLine(TRANSLATOR_GENERAL_TAGS_APPLICATION_CONTEXT_NAME, "", str);
        return 0;
    }
#endif //DLMS_IGNORE_XML_TRANSLATOR
    if (settings.GetUseLogicalNameReferencing())
    {
        if (name == 1 || name == 3)
        {
            return 0;
        }
        return DLMS_ERROR_CODE_FALSE;
    }
    if (name == 2 || name == 4)
    {
        return 0;
    }
    return DLMS_ERROR_CODE_FALSE;
}

int ValidateAare(
    CGXDLMSSettings& settings,
    CGXByteBuffer& buff)
{
    int ret;
    unsigned char tag;
    if ((ret = buff.GetUInt8(&tag)) != 0)
    {
        return ret;
    }
    if (settings.IsServer())
    {
        if (tag != (BER_TYPE_APPLICATION
            | BER_TYPE_CONSTRUCTED
            | PDU_TYPE_PROTOCOL_VERSION))
        {
            return DLMS_ERROR_CODE_INVALID_TAG;
        }
    }
    else
    {
        if (tag != (BER_TYPE_APPLICATION
            | BER_TYPE_CONSTRUCTED
            | PDU_TYPE_APPLICATION_CONTEXT_NAME))
        {
            return DLMS_ERROR_CODE_INVALID_TAG;
        }
    }
    return 0;
}

int UpdatePassword(
    CGXDLMSSettings& settings,
    CGXByteBuffer& buff
#ifndef DLMS_IGNORE_XML_TRANSLATOR
    , CGXDLMSTranslatorStructure* xml
#endif //DLMS_IGNORE_XML_TRANSLATOR
)
{
    CGXByteBuffer tmp;
    int ret;
    unsigned char ch;
    unsigned long len;
    if ((ret = GetAssociationField(buff, ch, len)) != 0)
    {
        return ret;
    }
    if (ch != 0x80)
    {
        return DLMS_ERROR_CODE_INVALID_TAG;
    }
    if (settings.GetAuthentication() != DLMS_AUTHENTICATION_LOW &&
        (len < (settings.GetAuthentication() == DLMS_AUTHENTICATION_HIGH_ECDSA ? 32u : 8u) || len > 64))
    {
        return DLMS_ERROR_CODE_INVALID_PARAMETER;
    }
    if ((ret = ReadAssociationValue(buff, tmp, len)) != 0)
    {
        return ret;
    }
    if (settings.GetAuthentication() == DLMS_AUTHENTICATION_LOW)
    {
        settings.SetPassword(tmp);
    }
    else
    {
        settings.SetCtoSChallenge(tmp);
    }
#ifndef DLMS_IGNORE_XML_TRANSLATOR
    if (xml != NULL)
    {
        if (xml->GetOutputType() == DLMS_TRANSLATOR_OUTPUT_TYPE_SIMPLE_XML)
        {
            std::string str;
            if (settings.GetAuthentication() == DLMS_AUTHENTICATION_LOW)
            {
                if (settings.GetPassword().IsAsciiString())
                {
                    xml->AppendComment(settings.GetPassword().ToString());
                }
                str = settings.GetPassword().ToHexString(false);
                xml->AppendLine(TRANSLATOR_GENERAL_TAGS_CALLING_AUTHENTICATION,
                    "", str);
            }
            else
            {
                str = settings.GetCtoSChallenge().ToHexString(false);
                xml->AppendLine(TRANSLATOR_GENERAL_TAGS_CALLING_AUTHENTICATION,
                    "", str);
            }
        }
        else
        {
            xml->AppendStartTag(TRANSLATOR_GENERAL_TAGS_CALLING_AUTHENTICATION);
            xml->AppendStartTag(TRANSLATOR_GENERAL_TAGS_CHAR_STRING);
            std::string str;
            if (settings.GetAuthentication() == DLMS_AUTHENTICATION_LOW)
            {
                str = settings.GetPassword().ToHexString(false);
                xml->Append(str);
            }
            else
            {
                str = settings.GetCtoSChallenge().ToHexString(false);
                xml->Append(str);
            }
            xml->AppendEndTag(TRANSLATOR_GENERAL_TAGS_CHAR_STRING);
            xml->AppendEndTag(TRANSLATOR_GENERAL_TAGS_CALLING_AUTHENTICATION);
        }
    }
#endif //DLMS_IGNORE_XML_TRANSLATOR
    return 0;
}

int UpdateAuthentication(
    CGXDLMSSettings& settings,
    CGXByteBuffer& buff)
{
    int ret;
    unsigned char ch;
    unsigned long len;
    if ((ret = GetBerLength(buff, len)) != 0)
    {
        return ret;
    }
    if (len != 7)
    {
        return DLMS_ERROR_CODE_INVALID_PARAMETER;
    }

    if ((ret = buff.GetUInt8(&ch)) != 0)
    {
        return ret;
    }
    if (ch != 0x60)
    {
        return DLMS_ERROR_CODE_INVALID_TAG;
    }
    if ((ret = buff.GetUInt8(&ch)) != 0)
    {
        return ret;
    }
    if (ch != 0x85)
    {
        return DLMS_ERROR_CODE_INVALID_TAG;
    }
    if ((ret = buff.GetUInt8(&ch)) != 0)
    {
        return ret;
    }
    if (ch != 0x74)
    {
        return DLMS_ERROR_CODE_INVALID_TAG;
    }
    if ((ret = buff.GetUInt8(&ch)) != 0)
    {
        return ret;
    }
    if (ch != 0x05)
    {
        return DLMS_ERROR_CODE_INVALID_TAG;
    }
    if ((ret = buff.GetUInt8(&ch)) != 0)
    {
        return ret;
    }
    if (ch != 0x08)
    {
        return DLMS_ERROR_CODE_INVALID_TAG;
    }
    if ((ret = buff.GetUInt8(&ch)) != 0)
    {
        return ret;
    }
    if (ch != 0x02)
    {
        return DLMS_ERROR_CODE_INVALID_TAG;
    }
    if ((ret = buff.GetUInt8(&ch)) != 0)
    {
        return ret;
    }
    if (ch > DLMS_AUTHENTICATION_HIGH_ECDSA)
    {
        return DLMS_ERROR_CODE_INVALID_TAG;
    }
    settings.SetAuthentication((DLMS_AUTHENTICATION)ch);
    return 0;
}

int CGXAPDU::GetUserInformation(
    CGXDLMSSettings& settings,
    CGXCipher* cipher,
    CGXByteBuffer& data)
{
    data.Clear();
    data.SetUInt8(DLMS_COMMAND_INITIATE_RESPONSE); // Tag for xDLMS-Initiate
    // response
    // Usage field for the response allowed component.// (not used)
    data.SetUInt8(settings.GetQualityOfService() == 0 ? 0 : 1);
    if (settings.GetQualityOfService() != 0) data.SetUInt8(settings.GetQualityOfService());
    // DLMS Version Number
    data.SetUInt8(06);
    data.SetUInt8(0x5F);
    data.SetUInt8(0x1F);
    // length of the conformance block
    data.SetUInt8(0x04);
    // encoding the number of unused bits in the bit string
    data.SetUInt8(0x00);
    SetConformanceToArray((unsigned int)settings.GetNegotiatedConformance(), data);
    data.SetUInt16(settings.GetMaxPduSize());
    // VAA Name VAA name (0x0007 for LN referencing and 0xFA00 for SN)
    if (settings.GetUseLogicalNameReferencing())
    {
        data.SetUInt16(0x0007);
    }
    else
    {
        data.SetUInt16(0xFA00);
    }
    if (cipher != NULL && cipher->IsCiphered())
    {
        return cipher->Encrypt(
            cipher->GetSecuritySuite(),
            cipher->GetSecurity(),
            DLMS_COUNT_TYPE_PACKET,
            settings.GetCipher()->GetFrameCounter(),
            DLMS_COMMAND_GLO_INITIATE_RESPONSE,
            cipher->GetSystemTitle(),
            cipher->GetBlockCipherKey(),
            data,
            true);
    }
    return 0;
}

int CGXAPDU::GenerateAarq(
    CGXDLMSSettings& settings,
    CGXCipher* cipher,
    CGXByteBuffer* encryptedData,
    CGXByteBuffer& data)
{
    int ret;
    CGXByteBuffer tmp;
    ///////////////////////////////////////////
    // Add Application context name.
    if ((ret = GenerateApplicationContextName(settings, tmp, cipher)) != 0)
    {
        return ret;
    }
    if ((ret = GetAuthenticationString(settings, tmp, encryptedData != NULL && encryptedData->GetSize() != 0)) != 0)
    {
        return ret;
    }
    if ((ret = GenerateUserInformation(settings, cipher, encryptedData, tmp)) != 0)
    {
        return ret;
    }
    // AARQ APDU Tag
    data.SetUInt8(BER_TYPE_APPLICATION | BER_TYPE_CONSTRUCTED);
    GXHelpers::SetObjectCount(tmp.GetSize(), data);
    data.Set(&tmp);
    return 0;
}

int handleResultComponent(DLMS_SOURCE_DIAGNOSTIC value)
{
    int ret;
    switch ((int)value)
    {
    case DLMS_SOURCE_DIAGNOSTIC_NO_REASON_GIVEN:
        ret = DLMS_ERROR_CODE_NO_REASON_GIVEN;
        break;
    case DLMS_SOURCE_DIAGNOSTIC_APPLICATION_CONTEXT_NAME_NOT_SUPPORTED:
        ret = DLMS_ERROR_CODE_APPLICATION_CONTEXT_NAME_NOT_SUPPORTED;
        break;
    case DLMS_SOURCE_DIAGNOSTIC_AUTHENTICATION_MECHANISM_NAME_NOT_RECOGNISED:
        ret = DLMS_ERROR_CODE_AUTHENTICATION_MECHANISM_NAME_NOT_RECOGNISED;
        break;
    case DLMS_SOURCE_DIAGNOSTIC_AUTHENTICATION_MECHANISM_NAME_REQUIRED:
        ret = DLMS_ERROR_CODE_AUTHENTICATION_MECHANISM_NAME_REQUIRED;
        break;
    case DLMS_SOURCE_DIAGNOSTIC_AUTHENTICATION_FAILURE:
        ret = DLMS_ERROR_CODE_AUTHENTICATION_FAILURE;
        break;
    default:
        //OK.
        ret = 0;
        break;
    }
    return ret;
}

int ParseProtocolVersion(CGXDLMSSettings& settings,
    CGXByteBuffer& buff)
{
    unsigned long cnt;
    unsigned char unusedBits, value, last;
    int ret;
    if ((ret = GetBerLength(buff, cnt)) != 0)
    {
        return ret;
    }
    if (cnt < 2)
    {
        return DLMS_ERROR_CODE_INVALID_PARAMETER;
    }
    if ((ret = buff.GetUInt8(&unusedBits)) != 0)
    {
        return ret;
    }
    if (unusedBits > 7)
    {
        return DLMS_ERROR_CODE_INVALID_PARAMETER;
    }
    if ((ret = buff.GetUInt8(&value)) != 0)
    {
        return ret;
    }
    last = value;
    for (unsigned long pos = 2; pos < cnt; ++pos)
    {
        if ((ret = buff.GetUInt8(&last)) != 0)
        {
            return ret;
        }
    }
    if ((last & ((1u << unusedBits) - 1u)) != 0 ||
        (settings.IsServer() && (value & 0x80) == 0))
    {
        return DLMS_ERROR_CODE_INVALID_PARAMETER;
    }
    CGXByteBuffer sb;
    GXHelpers::ToBitString(sb, settings.IsServer() ? 0x80 : value,
        settings.IsServer() ? 1 : (cnt == 2 ? 8 - unusedBits : 8));
    settings.SetProtocolVersion(sb.ToString().c_str());
    return 0;
}


#ifndef DLMS_IGNORE_XML_TRANSLATOR
void AppendServerSystemTitleToXml(
    CGXDLMSSettings& settings,
    CGXDLMSTranslatorStructure* xml,
    int tag)
{
    if (xml != NULL)
    {
        std::string str;
        // RespondingAuthentication
        if (xml->GetOutputType() == DLMS_TRANSLATOR_OUTPUT_TYPE_SIMPLE_XML)
        {
            str = settings.GetStoCChallenge().ToHexString(false);
            xml->AppendLine(tag, "", str);
        }
        else
        {
            xml->Append(tag, true);
            xml->Append((int)TRANSLATOR_GENERAL_TAGS_CHAR_STRING, true);
            str = settings.GetStoCChallenge().ToHexString(false);
            xml->Append(str);
            xml->Append((int)TRANSLATOR_GENERAL_TAGS_CHAR_STRING, false);
            xml->Append(tag, false);
            str = "\r\n";
            xml->Append(str);
        }
    }
}
#endif //DLMS_IGNORE_XML_TRANSLATOR

int CGXAPDU::ParsePDU2(
    CGXDLMSSettings& settings,
    CGXCipher* cipher,
    CGXByteBuffer& buff,
    DLMS_ASSOCIATION_RESULT& result,
    DLMS_SOURCE_DIAGNOSTIC& diagnostic
#ifndef DLMS_IGNORE_XML_TRANSLATOR
    , CGXDLMSTranslatorStructure* xml
#endif //DLMS_IGNORE_XML_TRANSLATOR
)
{
    CGXByteBuffer tmp;
    unsigned char tag, componentTag;
    unsigned long len;
    unsigned long len2;
    int ret;
    std::string str;
    enum
    {
        SENDER_REQUIREMENTS = 1,
        MECHANISM_NAME = 2,
        AUTHENTICATION_VALUE = 4
    };
    unsigned char authenticationFields = 0;
    bool callingTitleReceived = false;
    bool ciphered = false;
    result = DLMS_ASSOCIATION_RESULT_ACCEPTED;
    while (buff.GetPosition() < buff.GetSize())
    {
        if ((ret = buff.GetUInt8(&tag)) != 0)
        {
            return ret;
        }
        componentTag = tag;
        unsigned long fieldPosition = buff.GetPosition();
        unsigned long fieldLength;
        if ((ret = GetBerLength(buff, fieldLength)) != 0)
        {
            return ret;
        }
        unsigned long fieldEnd = buff.GetPosition() + fieldLength;
        buff.SetPosition(fieldPosition);
        switch (tag)
        {
            //0xA1
        case BER_TYPE_CONTEXT | BER_TYPE_CONSTRUCTED | PDU_TYPE_APPLICATION_CONTEXT_NAME:
        {
            if ((ret = ParseApplicationContextName(settings,
                buff
#ifndef DLMS_IGNORE_XML_TRANSLATOR
                , xml
#endif //DLMS_IGNORE_XML_TRANSLATOR
            )) != 0)
            {
                result = DLMS_ASSOCIATION_RESULT_PERMANENT_REJECTED;
                diagnostic = DLMS_SOURCE_DIAGNOSTIC_APPLICATION_CONTEXT_NAME_NOT_SUPPORTED;
                return 0;
            }
            unsigned char name = buff.GetData()[buff.GetPosition() - 1];
            ciphered = name == 3 || name == 4;
        }
        break;
        // 0xA2
        case BER_TYPE_CONTEXT | BER_TYPE_CONSTRUCTED | PDU_TYPE_CALLED_AP_TITLE:
            if (settings.IsServer())
            {
                if ((ret = GetAssociationField(buff, tag, len)) != 0)
                {
                    return ret;
                }
                if (tag != BER_TYPE_OCTET_STRING)
                {
                    return DLMS_ERROR_CODE_INVALID_TAG;
                }
                CGXByteBuffer bb;
                if ((ret = ReadAssociationValue(buff, bb, len)) != 0)
                {
                    return ret;
                }
                // The called title identifies the destination, not the peer.
#ifndef DLMS_IGNORE_XML_TRANSLATOR
                if (xml != NULL)
                {
                    //RespondingAPTitle
                    str = bb.ToHexString(false);
                    xml->AppendLine(DLMS_TRANSLATOR_TAGS_CALLED_AP_TITLE, "", str);
                }
#endif //DLMS_IGNORE_XML_TRANSLATOR
            }
            else
            {
                if ((ret = GetAssociationInteger(buff, tag)) != 0)
                {
                    return ret;
                }
                result = (DLMS_ASSOCIATION_RESULT)tag;
#ifndef DLMS_IGNORE_XML_TRANSLATOR
                if (xml != NULL)
                {
                    if (result != DLMS_ASSOCIATION_RESULT_ACCEPTED)
                    {
                        str = CGXDLMSConverter::ToString(result);
                        xml->AppendComment(str);
                    }
                    std::string str;
                    xml->IntegerToHex((unsigned long)result, 2, str);
                    xml->AppendLine(TRANSLATOR_GENERAL_TAGS_ASSOCIATION_RESULT, "", str);
                    xml->AppendStartTag(TRANSLATOR_GENERAL_TAGS_RESULT_SOURCE_DIAGNOSTIC);
                }
#endif //DLMS_IGNORE_XML_TRANSLATOR
            }
            break;
            // 0xA3 SourceDiagnostic
        case BER_TYPE_CONTEXT | BER_TYPE_CONSTRUCTED | PDU_TYPE_CALLED_AE_QUALIFIER:
            if ((ret = GetAssociationField(buff, tag, len)) != 0)
            {
                return ret;
            }
            if (settings.IsServer())
            {
                CGXByteBuffer calledAEQualifier;
                if ((ret = ReadAssociationValue(buff, calledAEQualifier, len)) != 0)
                {
                    return ret;
                }
#ifndef DLMS_IGNORE_XML_TRANSLATOR
                if (xml != NULL)
                {
                    str = calledAEQualifier.ToHexString(false);
                    xml->AppendLine(DLMS_TRANSLATOR_TAGS_CALLED_AE_QUALIFIER, "", str);
                }
#endif //DLMS_IGNORE_XML_TRANSLATOR
            }
            else
            {
                bool provider = tag == 0xA2;
                if (tag != 0xA1 && !provider)
                {
                    return DLMS_ERROR_CODE_INVALID_TAG;
                }
                unsigned long diagnosticEnd = buff.GetPosition() + len;
                if ((ret = buff.GetUInt8(&tag)) != 0 ||
                    (ret = GetBerLength(buff, len)) != 0)
                {
                    return ret;
                }
                if (tag != BER_TYPE_INTEGER || len != 1 ||
                    buff.GetPosition() + len != diagnosticEnd)
                {
                    return DLMS_ERROR_CODE_INVALID_TAG;
                }
                if ((ret = buff.GetUInt8(&tag)) != 0)
                {
                    return ret;
                }
                diagnostic = (DLMS_SOURCE_DIAGNOSTIC)((provider ? 0x80 : 0) | tag);
#ifndef DLMS_IGNORE_XML_TRANSLATOR
                if (xml != NULL)
                {
                    if (diagnostic != DLMS_SOURCE_DIAGNOSTIC_NONE)
                    {
                        str = CGXDLMSConverter::ToString(diagnostic);
                        xml->AppendComment(str);
                    }
                    std::string str;
                    xml->IntegerToHex((long)tag, 2, str);
                    xml->AppendLine(provider ? TRANSLATOR_GENERAL_TAGS_ACSE_SERVICE_PROVIDER : TRANSLATOR_GENERAL_TAGS_ACSE_SERVICE_USER, "", str);
                    xml->AppendEndTag(TRANSLATOR_GENERAL_TAGS_RESULT_SOURCE_DIAGNOSTIC);
                }
#endif //DLMS_IGNORE_XML_TRANSLATOR
            }
            break;
            // 0xA4: called AP invocation ID in AARQ, responding title in AARE.
        case BER_TYPE_CONTEXT | BER_TYPE_CONSTRUCTED | PDU_TYPE_CALLED_AP_INVOCATION_ID:
            if (settings.IsServer())
            {
                if ((ret = GetAssociationInteger(buff, tag)) != 0)
                {
                    return ret;
                }
                len = tag;
#ifndef DLMS_IGNORE_XML_TRANSLATOR
                if (xml != NULL)
                {
                    //RespondingAPTitle
                    std::string str;
                    xml->IntegerToHex((long)len, 2, str);
                    xml->AppendLine(DLMS_TRANSLATOR_TAGS_CALLED_AP_INVOCATION_ID, "", str);
                }
#endif //DLMS_IGNORE_XML_TRANSLATOR
            }
            else
            {
                if ((ret = GetAssociationField(buff, tag, len)) != 0)
                {
                    return ret;
                }
                if (tag != BER_TYPE_OCTET_STRING || len != 8)
                {
                    return DLMS_ERROR_CODE_INVALID_TAG;
                }
                tmp.Clear();
                if ((ret = ReadAssociationValue(buff, tmp, len)) != 0)
                {
                    return ret;
                }
                settings.SetSourceSystemTitle(tmp);
#ifndef DLMS_IGNORE_XML_TRANSLATOR
                if (xml != NULL)
                {
                    //RespondingAPTitle
                    str = tmp.ToHexString(false);
                    xml->AppendLine(TRANSLATOR_GENERAL_TAGS_RESPONDING_AP_TITLE, "", str);
                }
#endif //DLMS_IGNORE_XML_TRANSLATOR
            }
            break;
            // 0xA6 Client system title.
        case BER_TYPE_CONTEXT | BER_TYPE_CONSTRUCTED | PDU_TYPE_CALLING_AP_TITLE:
            if ((ret = GetAssociationField(buff, tag, len)) != 0)
            {
                return ret;
            }
            if (tag != BER_TYPE_OCTET_STRING)
            {
                return DLMS_ERROR_CODE_INVALID_TAG;
            }
            if (len != 8)
            {
                result = DLMS_ASSOCIATION_RESULT_PERMANENT_REJECTED;
                diagnostic = len > 8 ? DLMS_SOURCE_DIAGNOSTIC_NO_REASON_GIVEN :
                    DLMS_SOURCE_DIAGNOSTIC_APPLICATION_CALLING_AP_TITLE_NOT_RECOGNIZED;
                return 0;
            }
            callingTitleReceived = true;
            tmp.Clear();
            if ((ret = ReadAssociationValue(buff, tmp, len)) != 0)
            {
                return ret;
            }
            settings.SetSourceSystemTitle(tmp);
#ifndef DLMS_IGNORE_XML_TRANSLATOR
            if (xml != NULL)
            {
                //CallingAPTitle
                str = tmp.ToHexString(false);
                xml->AppendLine(TRANSLATOR_GENERAL_TAGS_CALLING_AP_TITLE, "", str);
            }
#endif //DLMS_IGNORE_XML_TRANSLATOR
            break;
            // 0xAA Responding authentication value.
        case BER_TYPE_CONTEXT | BER_TYPE_CONSTRUCTED | PDU_TYPE_SENDER_ACSE_REQUIREMENTS:
            if ((ret = GetAssociationField(buff, tag, len)) != 0)
            {
                return ret;
            }
            if (tag != BER_TYPE_CONTEXT)
            {
                return DLMS_ERROR_CODE_INVALID_TAG;
            }
            if (settings.GetAuthentication() > DLMS_AUTHENTICATION_LOW &&
                (len < (settings.GetAuthentication() == DLMS_AUTHENTICATION_HIGH_ECDSA ? 32u : 8u) || len > 64))
            {
                return DLMS_ERROR_CODE_INVALID_PARAMETER;
            }
            tmp.Clear();
            if ((ret = ReadAssociationValue(buff, tmp, len)) != 0)
            {
                return ret;
            }
            settings.SetStoCChallenge(tmp);
#ifndef DLMS_IGNORE_XML_TRANSLATOR
            AppendServerSystemTitleToXml(settings, xml, componentTag);
#endif //DLMS_IGNORE_XML_TRANSLATOR
            break;
            //Client AEInvocationId.
        case BER_TYPE_CONTEXT | BER_TYPE_CONSTRUCTED | PDU_TYPE_CALLING_AE_INVOCATION_ID://0xA9
            if ((ret = GetAssociationInteger(buff, tag)) != 0)
            {
                return ret;
            }
            settings.SetUserID(tag);
#ifndef DLMS_IGNORE_XML_TRANSLATOR
            if (xml != NULL)
            {
                std::string str;
                xml->IntegerToHex((long)tag, 2, str);
                xml->AppendLine(TRANSLATOR_GENERAL_TAGS_CALLING_AE_INVOCATION_ID, "", str);
            }
#endif //DLMS_IGNORE_XML_TRANSLATOR
            break;
            //Client CalledAeInvocationId.
        case BER_TYPE_CONTEXT | BER_TYPE_CONSTRUCTED | PDU_TYPE_CALLED_AE_INVOCATION_ID://0xA5
            if ((ret = GetAssociationField(buff, tag, len2)) != 0)
            {
                return ret;
            }
            if (tag != BER_TYPE_OCTET_STRING && (tag != BER_TYPE_INTEGER || len2 != 1))
            {
                return DLMS_ERROR_CODE_INVALID_TAG;
            }
            if (tag == BER_TYPE_OCTET_STRING)
            {
                CGXByteBuffer tmp;
                if ((ret = ReadAssociationValue(buff, tmp, len2)) != 0)
                {
                    return ret;
                }
                CGXx509Certificate cert;
                if ((ret = CGXx509Certificate::FromByteArray(tmp, cert)) != 0)
                {
                    return ret;
                }
                if (settings.GetCipher() == NULL)
                {
                    return DLMS_ERROR_CODE_INVALID_PARAMETER;
                }
                settings.SetServerPublicKeyCertificate(cert);
                if ((cert.GetKeyUsage() & DLMS_KEY_USAGE_KEY_CERT_SIGN) != 0)
                {
                    settings.GetCipher()->GetKeyAgreementKeyPair().first = cert.GetPublicKey();
                }
                if ((cert.GetKeyUsage() & DLMS_KEY_USAGE_DIGITAL_SIGNATURE) != 0)
                {
                    settings.GetCipher()->GetSigningKeyPair().first = cert.GetPublicKey();
                }
            }
            else
            {
                if ((ret = buff.GetUInt8(&tag)) != 0)
                {
                    return ret;
                }
                if (!settings.IsServer())
                {
                    settings.SetUserID(tag);
                }
#ifndef DLMS_IGNORE_XML_TRANSLATOR
                if (xml != NULL)
                {
                    std::string str;
                    xml->IntegerToHex((long)tag, 2, str);
                    xml->AppendLine(TRANSLATOR_GENERAL_TAGS_CALLED_AE_INVOCATION_ID, "", str);
                }
#endif //DLMS_IGNORE_XML_TRANSLATOR
            }
            break;
            //Server RespondingAEInvocationId.
        case BER_TYPE_CONTEXT | BER_TYPE_CONSTRUCTED | PDU_TYPE_CALLING_AE_QUALIFIER://0xA7
            if ((ret = GetAssociationField(buff, tag, len2)) != 0)
            {
                return ret;
            }
            if (tag != BER_TYPE_OCTET_STRING && (tag != BER_TYPE_INTEGER || len2 != 1))
            {
                return DLMS_ERROR_CODE_INVALID_TAG;
            }
            if (tag == BER_TYPE_OCTET_STRING)
            {
                //If public key certificate is coming part of AARQ.
                CGXByteBuffer tmp;
                if ((ret = ReadAssociationValue(buff, tmp, len2)) != 0)
                {
                    return ret;
                }
                CGXx509Certificate cert;
                if ((ret = CGXx509Certificate::FromByteArray(tmp, cert)) != 0)
                {
                    return ret;
                }
                if (settings.GetCipher() == NULL)
                {
                    return DLMS_ERROR_CODE_INVALID_PARAMETER;
                }
                settings.SetClientPublicKeyCertificate(cert);
                if ((cert.GetKeyUsage() & DLMS_KEY_USAGE_KEY_CERT_SIGN) != 0)
                {
                    std::pair<CGXPublicKey, CGXPrivateKey> kp(cert.GetPublicKey(),
                        settings.GetCipher()->GetKeyAgreementKeyPair().second);
                    settings.GetCipher()->SetKeyAgreementKeyPair(kp);
                }
                if ((cert.GetKeyUsage() & DLMS_KEY_USAGE_DIGITAL_SIGNATURE) != 0)
                {
                    std::pair<CGXPublicKey, CGXPrivateKey> kp(cert.GetPublicKey(),
                        settings.GetCipher()->GetSigningKeyPair().second);
                    settings.GetCipher()->SetSigningKeyPair(kp);
                }
            }
            else
            {
                if ((ret = buff.GetUInt8(&tag)) != 0)
                {
                    return ret;
                }
                settings.SetUserID(tag);
#ifndef DLMS_IGNORE_XML_TRANSLATOR
                if (xml != NULL)
                {
                    xml->IntegerToHex((long)tag, 2, str);
                    xml->AppendLine(TRANSLATOR_GENERAL_TAGS_RESPONDING_AE_INVOCATION_ID, "", str);
                }
#endif //DLMS_IGNORE_XML_TRANSLATOR
            }
            break;
        case BER_TYPE_CONTEXT | BER_TYPE_CONSTRUCTED | PDU_TYPE_CALLING_AP_INVOCATION_ID://0xA8
            if ((ret = GetAssociationInteger(buff, tag)) != 0)
            {
                return ret;
            }
            len = tag;
#ifndef DLMS_IGNORE_XML_TRANSLATOR
            if (xml != NULL)
            {
                //CallingApInvocationId
                std::string str;
                xml->IntegerToHex((long)len, 2, str);
                xml->AppendLine(DLMS_TRANSLATOR_TAGS_CALLING_AP_INVOCATION_ID, "Value", str);
            }
#endif //DLMS_IGNORE_XML_TRANSLATOR
            break;
            //  0x8A or 0x88
        case BER_TYPE_CONTEXT | PDU_TYPE_SENDER_ACSE_REQUIREMENTS:
        case BER_TYPE_CONTEXT | PDU_TYPE_CALLING_AP_INVOCATION_ID:
            // Get sender ACSE-requirements field component.
            if ((ret = GetBerLength(buff, len)) != 0)
            {
                return ret;
            }
            if (len != 2)
            {
                return DLMS_ERROR_CODE_INVALID_TAG;
            }
            if ((ret = buff.GetUInt8(&tag)) != 0)
            {
                return ret;
            }
            if (tag != BER_TYPE_OBJECT_DESCRIPTOR)
            {
                return DLMS_ERROR_CODE_INVALID_TAG;
            }
            if ((ret = buff.GetUInt8(&tag)) != 0)
            {
                return ret;
            }
            if (componentTag == 0x8A && tag == 0x80)
            {
                authenticationFields |= SENDER_REQUIREMENTS;
            }
            //SenderACSERequirements
#ifndef DLMS_IGNORE_XML_TRANSLATOR
            if (xml != NULL)
            {
                str = "1";
                xml->AppendLine(componentTag, "", str);
            }
#endif //DLMS_IGNORE_XML_TRANSLATOR
            break;
            //  0x8B or 0x89
        case BER_TYPE_CONTEXT | PDU_TYPE_MECHANISM_NAME:
        case BER_TYPE_CONTEXT | PDU_TYPE_CALLING_AE_INVOCATION_ID:
            if ((ret = UpdateAuthentication(settings, buff)) != 0)
            {
                return ret;
            }
            if (componentTag == 0x8B)
            {
                authenticationFields |= MECHANISM_NAME;
            }
#ifndef DLMS_IGNORE_XML_TRANSLATOR
            if (xml != NULL)
            {
                if (xml->GetOutputType() == DLMS_TRANSLATOR_OUTPUT_TYPE_SIMPLE_XML)
                {
                    str = CGXDLMSConverter::ToString(settings.GetAuthentication());
                    xml->AppendLine((unsigned long)tag, "", str);
                }
                else
                {
                    str = GXHelpers::IntToString(settings.GetAuthentication());
                    xml->AppendLine((unsigned long)tag, "", str);
                }
            }
#endif //DLMS_IGNORE_XML_TRANSLATOR
            break;
            // 0xAC
        case BER_TYPE_CONTEXT | BER_TYPE_CONSTRUCTED | PDU_TYPE_CALLING_AUTHENTICATION_VALUE:
            if ((ret = UpdatePassword(settings,
                buff
#ifndef DLMS_IGNORE_XML_TRANSLATOR
                , xml
#endif //DLMS_IGNORE_XML_TRANSLATOR

            )) != 0)
            {
                return ret;
            }
            authenticationFields |= AUTHENTICATION_VALUE;
            break;
            // 0xBE
        case BER_TYPE_CONTEXT | BER_TYPE_CONSTRUCTED | PDU_TYPE_USER_INFORMATION:
            //Check result component. Some meters are returning invalid user-information if connection failed.
            if (
#ifndef DLMS_IGNORE_XML_TRANSLATOR
                xml == NULL &&
#endif //DLMS_IGNORE_XML_TRANSLATOR
                result != DLMS_ASSOCIATION_RESULT_ACCEPTED
                && diagnostic != DLMS_SOURCE_DIAGNOSTIC_NONE)
            {
                return handleResultComponent(diagnostic);
            }
            if ((ret = ParseUserInformation(settings,
                cipher,
                buff
#ifndef DLMS_IGNORE_XML_TRANSLATOR
                , xml
#endif //DLMS_IGNORE_XML_TRANSLATOR
            )) != 0)
            {
                if (ret == DLMS_ERROR_CODE_INVOCATION_COUNTER_TOO_SMALL ||
                    ret == DLMS_ERROR_CODE_INVALID_DECIPHERING_ERROR ||
                    ret == DLMS_ERROR_CODE_INVALID_SECURITY_SUITE)
                {
                    return ret;
                }
                result = DLMS_ASSOCIATION_RESULT_PERMANENT_REJECTED;
                diagnostic = DLMS_SOURCE_DIAGNOSTIC_NO_REASON_GIVEN;
                return 0;
            }
            break;
        case BER_TYPE_CONTEXT: //0x80
            if (ParseProtocolVersion(settings, buff) != 0)
            {
                result = DLMS_ASSOCIATION_RESULT_PERMANENT_REJECTED;
                diagnostic = (DLMS_SOURCE_DIAGNOSTIC)0x82;
                return 0;
            }
            break;
        default:
            // Unknown tags.
            if (buff.GetPosition() < buff.GetSize())
            {
                if ((ret = GetBerLength(buff, len)) != 0)
                {
                    return ret;
                }
                buff.SetPosition(buff.GetPosition() + len);
            }
            break;
        }
        if (buff.GetPosition() != fieldEnd)
        {
            return DLMS_ERROR_CODE_INVALID_PARAMETER;
        }
    }
#ifndef DLMS_IGNORE_XML_TRANSLATOR
    if (xml == NULL)
#endif
    {
        // Validate the completed association independently of component order.
        unsigned char required = (ciphered || authenticationFields != 0 ||
            settings.GetAuthentication() != DLMS_AUTHENTICATION_NONE) ?
            (SENDER_REQUIREMENTS | MECHANISM_NAME |
                ((settings.GetAuthentication() != DLMS_AUTHENTICATION_NONE ||
                    (authenticationFields & AUTHENTICATION_VALUE) != 0) ? AUTHENTICATION_VALUE : 0)) : 0;
        if (settings.IsServer() && (authenticationFields & MECHANISM_NAME) != 0 &&
            settings.GetAuthentication() == DLMS_AUTHENTICATION_HIGH_GMAC)
        {
            const unsigned char emptyTitle[8] = {0};
            if (!callingTitleReceived || settings.GetSourceSystemTitle().GetSize() != 8 ||
                memcmp(settings.GetSourceSystemTitle().GetData(), emptyTitle, 8) == 0)
            {
                result = DLMS_ASSOCIATION_RESULT_PERMANENT_REJECTED;
                diagnostic = DLMS_SOURCE_DIAGNOSTIC_APPLICATION_CALLING_AP_TITLE_NOT_RECOGNIZED;
                return 0;
            }
        }
        if (settings.IsServer() && (required & ~authenticationFields) != 0 &&
            result == DLMS_ASSOCIATION_RESULT_ACCEPTED)
        {
            result = DLMS_ASSOCIATION_RESULT_PERMANENT_REJECTED;
            diagnostic = DLMS_SOURCE_DIAGNOSTIC_AUTHENTICATION_FAILURE;
            return 0;
        }
        if (settings.GetExpectedSecurityPolicy() != 0xFF &&
            (cipher == NULL || cipher->GetSecurity() != settings.GetExpectedSecurityPolicy()))
        {
            return DLMS_ERROR_CODE_INVALID_DECIPHERING_ERROR;
        }
    }
    //All meters don't send user-information if connection is failed.
    //For this reason result component is check again.
#ifndef DLMS_IGNORE_XML_TRANSLATOR
    if (xml == NULL)
#endif //DLMS_IGNORE_XML_TRANSLATOR
    {
        return handleResultComponent(diagnostic);
    }
    return 0;
}

int CGXAPDU::ParsePDU(
    CGXDLMSSettings& settings,
    CGXCipher* cipher,
    CGXByteBuffer& buff,
    DLMS_ASSOCIATION_RESULT& result,
    DLMS_SOURCE_DIAGNOSTIC& diagnostic
#ifndef DLMS_IGNORE_XML_TRANSLATOR
    , CGXDLMSTranslatorStructure* xml
#endif //DLMS_IGNORE_XML_TRANSLATOR
)
{
    unsigned long len;
    int ret;
    settings.SetUserID(-1);
    result = DLMS_ASSOCIATION_RESULT_ACCEPTED;
    diagnostic = DLMS_SOURCE_DIAGNOSTIC_NONE;
    // Get AARE tag and length
    if ((ret = ValidateAare(settings, buff)) != 0)
    {
        return ret;
    }
    if ((ret = GetBerLength(buff, len)) != 0)
    {
        return ret;
    }
    if (len != buff.Available())
    {
        return DLMS_ERROR_CODE_OUTOFMEMORY;
    }
    unsigned long position = buff.GetPosition();
    ret = ValidateComponents(buff, buff.GetSize(), 0);
    buff.SetPosition(position);
    if (ret != 0)
    {
        return ret;
    }
    //Opening tags
#ifndef DLMS_IGNORE_XML_TRANSLATOR
    if (xml != NULL)
    {
        if (settings.IsServer())
        {
            xml->AppendStartTag(DLMS_COMMAND_AARQ);
        }
        else
        {
            xml->AppendStartTag(DLMS_COMMAND_AARE);
        }
    }
#endif //DLMS_IGNORE_XML_TRANSLATOR
    ret = ParsePDU2(
        settings,
        cipher,
        buff,
        result,
        diagnostic
#ifndef DLMS_IGNORE_XML_TRANSLATOR
        , xml
#endif //DLMS_IGNORE_XML_TRANSLATOR
    );
    //Closing tags
#ifndef DLMS_IGNORE_XML_TRANSLATOR
    if (xml != NULL)
    {
        if (settings.IsServer())
        {
            xml->AppendEndTag(DLMS_COMMAND_AARQ);
        }
        else
        {
            xml->AppendEndTag(DLMS_COMMAND_AARE);
        }
    }
#endif //DLMS_IGNORE_XML_TRANSLATOR
    return ret;
}

/**
 * Server generates AARE message.
 */
int CGXAPDU::GenerateAARE(
    CGXDLMSSettings& settings,
    CGXByteBuffer& data,
    DLMS_ASSOCIATION_RESULT result,
    DLMS_SOURCE_DIAGNOSTIC diagnostic,
    CGXCipher* cipher,
    CGXByteBuffer* errorData,
    CGXByteBuffer* encryptedData)
{
    int ret;
    unsigned long offset = data.GetSize();
    // Set AARE tag and length 0x61
    data.SetUInt8(BER_TYPE_APPLICATION | BER_TYPE_CONSTRUCTED | PDU_TYPE_APPLICATION_CONTEXT_NAME);
    // Length is updated later.
    data.SetUInt8(0);
    if ((ret = GenerateApplicationContextName(settings, data, cipher)) != 0)
    {
        return ret;
    }
    // Result 0xA2
    data.SetUInt8(BER_TYPE_CONTEXT | BER_TYPE_CONSTRUCTED | BER_TYPE_INTEGER);
    data.SetUInt8(3); // len
    // Tag
    data.SetUInt8(BER_TYPE_INTEGER);
    // Choice for result (INTEGER, universal)
    data.SetUInt8(1); // Len
    // ResultValue
    data.SetUInt8(result);
    // SourceDiagnostic
    data.SetUInt8(0xA3);
    data.SetUInt8(5); // len
    data.SetUInt8(((unsigned char)diagnostic & 0x80) ? 0xA2 : 0xA1); // Provider/user diagnostic.
    data.SetUInt8(3); // len
    data.SetUInt8(2); // Tag
    // Choice for result (INTEGER, universal)
    data.SetUInt8(1); // Len
    // diagnostic
    data.SetUInt8((unsigned char)diagnostic & 0x7F);
    // SystemTitle
    if (cipher != NULL
        && (cipher->IsCiphered() ||
            settings.GetAuthentication() == DLMS_AUTHENTICATION_HIGH_GMAC ||
            settings.GetAuthentication() == DLMS_AUTHENTICATION_HIGH_SHA256 ||
            settings.GetAuthentication() == DLMS_AUTHENTICATION_HIGH_ECDSA))
    {
        data.SetUInt8(BER_TYPE_CONTEXT | BER_TYPE_CONSTRUCTED | PDU_TYPE_CALLED_AP_INVOCATION_ID);
        GXHelpers::SetObjectCount(2 + cipher->GetSystemTitle().GetSize(), data);
        data.SetUInt8(BER_TYPE_OCTET_STRING);
        GXHelpers::SetObjectCount(cipher->GetSystemTitle().GetSize(), data);
        data.Set(cipher->GetSystemTitle().GetData(), cipher->GetSystemTitle().GetSize());
    }
    //Add CallingAeQualifier.
    if (settings.GetAuthentication() == DLMS_AUTHENTICATION_HIGH_ECDSA &&
        settings.GetServerPublicKeyCertificate().m_RawData.GetSize() != 0)
    {
        unsigned long len = settings.GetServerPublicKeyCertificate().m_RawData.GetSize();
        data.SetUInt8(BER_TYPE_CONTEXT | BER_TYPE_CONSTRUCTED | PDU_TYPE_CALLING_AE_QUALIFIER);
        GXHelpers::SetObjectCount(1 + GXHelpers::GetObjectCountSizeInBytes(len) + len, data);
        data.SetUInt8(BER_TYPE_OCTET_STRING);
        GXHelpers::SetObjectCount(len, data);
        data.Set(settings.GetServerPublicKeyCertificate().m_RawData.GetData(), len);
    }
        else if (settings.GetUserID() != 0xFF && settings.GetAuthentication() != DLMS_AUTHENTICATION_NONE)
    {
        data.SetUInt8(BER_TYPE_CONTEXT | BER_TYPE_CONSTRUCTED | PDU_TYPE_CALLING_AE_QUALIFIER);
        //LEN
        data.SetUInt8(3);
        data.SetUInt8(BER_TYPE_INTEGER);
        //LEN
        data.SetUInt8(1);
        data.SetUInt8(settings.GetUserID());
    }
    if (settings.GetAuthentication() > DLMS_AUTHENTICATION_LOW)
    {
        // Add server ACSE-requirenents field component.
        data.SetUInt8(0x88);
        data.SetUInt8(0x02); // Len.
        data.SetUInt16(0x0780);
        // Add tag.
        data.SetUInt8(0x89);
        data.SetUInt8(0x07); // Len
        data.SetUInt8(0x60);
        data.SetUInt8(0x85);
        data.SetUInt8(0x74);
        data.SetUInt8(0x05);
        data.SetUInt8(0x08);
        data.SetUInt8(0x02);
        data.SetUInt8(settings.GetAuthentication());
        // Add tag.
        data.SetUInt8(0xAA);
        GXHelpers::SetObjectCount(2 + settings.GetStoCChallenge().GetSize(), data); // Len
        data.SetUInt8(BER_TYPE_CONTEXT);
        GXHelpers::SetObjectCount(settings.GetStoCChallenge().GetSize(), data);
        data.Set(settings.GetStoCChallenge().GetData(), settings.GetStoCChallenge().GetSize());
    }
    if (result == DLMS_ASSOCIATION_RESULT_ACCEPTED || cipher == NULL || cipher->GetSecurity() == DLMS_SECURITY_NONE)
    {
        // Add User Information. Tag 0xBE
        data.SetUInt8(BER_TYPE_CONTEXT | BER_TYPE_CONSTRUCTED | PDU_TYPE_USER_INFORMATION);
        CGXByteBuffer tmp;
        if (encryptedData != NULL && encryptedData->GetSize() != 0)
        {
            tmp.Capacity(2 + encryptedData->GetSize());
            tmp.SetUInt8(DLMS_COMMAND_GLO_INITIATE_RESPONSE);
            GXHelpers::SetObjectCount(encryptedData->GetSize(), tmp);
            tmp.Set(encryptedData);
        }
        else
        {
            if (errorData != NULL && errorData->GetSize() != 0)
            {
                tmp.Set(errorData);
            }
            else
            {
                if ((ret = GetUserInformation(settings, cipher, tmp)) != 0)
                {
                    return ret;
                }
            }
        }

        GXHelpers::SetObjectCount(2 + tmp.GetSize(), data);
        // Coding the choice for user-information (Octet STRING, universal)
        data.SetUInt8(BER_TYPE_OCTET_STRING);
        // Length
        GXHelpers::SetObjectCount(tmp.GetSize(), data);
        data.Set(&tmp);
    }
    data.SetUInt8(offset + 1, (unsigned char)(data.GetSize() - offset - 2));
    return 0;
}
