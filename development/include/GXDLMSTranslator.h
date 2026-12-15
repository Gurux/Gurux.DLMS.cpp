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

#ifndef GXDLMSTRANSLATOR_H
#define GXDLMSTRANSLATOR_H

#include "GXIgnore.h"
#ifndef DLMS_IGNORE_XML_TRANSLATOR
#include <algorithm>
#include <cstdlib>
#include "enums.h"
#include "GXBytebuffer.h"
#include "TranslatorSimpleTags.h"
#include "TranslatorStandardTags.h"
#include "GXDLMSTranslatorStructure.h"
#include "GXDLMSSettings.h"
#include "GXDLMSTranslatorContext.h"
#include "GXDLMSTranslatorMessage.h"


/** @brief Native DLMS XML/data/PDU/transport translation without meter I/O.
 * @note Instances own their fragmented-message state. Serialize access to an
 * instance; use separate instances for independent receive streams.
 */
class CGXDLMSTranslator
{
    DLMS_TRANSLATOR_OUTPUT_TYPE m_OutputType;
    unsigned short m_SAck, m_RAck;
    bool sending;
    unsigned char m_SSendSequence;
    unsigned char m_SReceiveSequence;
    unsigned char m_RSendSequence;
    unsigned char m_RReceiveSequence;
    bool m_Comments;
    std::map<unsigned long, std::string> m_Tags;
    std::map<std::string, unsigned long> m_TagsByName;
    bool m_PduOnly;
    bool m_CompletePdu;
    bool m_Hex;
    bool m_ShowStringAsHex;
    bool m_OmitXmlDeclaration;
    bool m_OmitXmlNameSpace;
    // Sending data in multiple frames.
    bool m_MultipleFrames;

    // If only PDUs are shown and PDU is received on parts.
    CGXByteBuffer m_PduFrames;

    int PduToXml(CGXByteBuffer& value, bool omitDeclaration, bool omitNameSpace, std::string& output);

    int PduToXml(CGXDLMSTranslatorStructure* xml, CGXByteBuffer& value, bool omitDeclaration, bool omitNameSpace, bool allowUnknownCommand, std::string& output, CGXDLMSTranslatorContext* context = NULL);
    void GetCiphering(CGXDLMSSettings& settings, bool force);
    /** @brief Encode XML without applying an outbound security envelope. */
    int XmlToPduPlain(const std::string& xml, CGXByteBuffer& pdu);
    /** @brief Verify general-signing or derive and decrypt general-ciphering content. */
    int DecryptGeneralPdu(CGXByteBuffer& value, CGXDLMSTranslatorContext& context, CGXByteBuffer& plain);
    /** @brief Serialize validated general-signing/ciphering envelope metadata. */
    int GeneralPduToXml(CGXByteBuffer& value, CGXDLMSTranslatorContext* context, CGXDLMSTranslatorStructure* xml);
    /** @brief Decode ACSE BER fields without running association negotiation. */
    int AssociationPduToXml(unsigned char command, CGXByteBuffer& value, CGXDLMSTranslatorContext* context, CGXDLMSTranslatorStructure* xml);
public:
    // Are comments added.
    bool GetComments();
    // Are comments added.
    void SetComments(bool value);

    // Is only PDU shown when data is parsed with MessageToXml.
    bool GetPduOnly();
    // Is only PDU shown when data is parsed with MessageToXml.
    void SetPduOnly(bool value);

    // Is only complete PDU parsed and shown.
    bool GetCompletePdu();
    // Is only complete PDU parsed and shown.
    void SetCompletePdu(bool value);

    // Are numeric values shown as hex.
    bool GetHex();
    // Are numeric values shown as hex.
    void SetHex(bool value);

    // Is string serialized as hex.
    bool GetShowStringAsHex();
    // Is string serialized as hex.
    void SetShowStringAsHex(bool value);

    // Is XML declaration skipped.
    bool GetOmitXmlDeclaration();
    // Is XML declaration skipped.
    void SetOmitXmlDeclaration(bool value);

    // Is XML declaration skipped.
    bool GetOmitXmlNameSpace();
    // Is XML declaration skipped.
    void SetOmitXmlNameSpace(bool value);

    DLMS_SECURITY m_Security;
    /**
    * System title.
    */
    CGXByteBuffer m_SystemTitle;

    /**
    * Server System title.
    */
    CGXByteBuffer m_ServerSystemTitle;

    /**
    * Dedicated key.
    */
    CGXByteBuffer m_DedicatedKey;

    /**
    * Is data encrypted.
    */
    bool m_Encrypt;

    /**
    *  Block cipher key.
    */
    CGXByteBuffer m_BlockCipherKey;
    /**
    *  Block Authentication key.
    */
    CGXByteBuffer m_AuthenticationKey;

    /**
     * Frame counter. AKA Invocation counter.
     */
    unsigned long m_FrameCounter;

    /*
    * Get all tags.
    * type: Output type.
    * list: List of tags by ID.
    * tagsByName: List of tags by name.
    */
    static void GetTags(DLMS_TRANSLATOR_OUTPUT_TYPE type,
        std::map<unsigned long, std::string>& list,
        std::map<std::string, unsigned long>& tagsByName)
    {
        if (type == DLMS_TRANSLATOR_OUTPUT_TYPE_SIMPLE_XML)
        {
            CTranslatorSimpleTags::GetGeneralTags(type, list);
            CTranslatorSimpleTags::GetSnTags(type, list);
            CTranslatorSimpleTags::GetLnTags(type, list);
            CTranslatorSimpleTags::GetGloTags(type, list);
            CTranslatorSimpleTags::GetDedTags(type, list);
            CTranslatorSimpleTags::GetTranslatorTags(type, list);
            CTranslatorSimpleTags::GetDataTypeTags(list);
        }
        else
        {
            CTranslatorStandardTags::GetGeneralTags(type, list);
            CTranslatorStandardTags::GetSnTags(type, list);
            CTranslatorStandardTags::GetLnTags(type, list);
            CTranslatorStandardTags::GetGloTags(type, list);
            CTranslatorStandardTags::GetDedTags(type, list);
            CTranslatorStandardTags::GetTranslatorTags(type, list);
            CTranslatorStandardTags::GetDataTypeTags(list);
        }
        list[DLMS_COMMAND_GENERAL_CIPHERING] = type == DLMS_TRANSLATOR_OUTPUT_TYPE_SIMPLE_XML ? "GeneralCiphering" : "general-ciphering";
        list[0xDF] = type == DLMS_TRANSLATOR_OUTPUT_TYPE_SIMPLE_XML ? "GeneralSigning" : "general-signing";
        list[DLMS_TRANSLATOR_TAGS_CONTENT] = type == DLMS_TRANSLATOR_OUTPUT_TYPE_SIMPLE_XML ? "Content" : "content";
        list[DLMS_TRANSLATOR_TAGS_SIGNATURE] = type == DLMS_TRANSLATOR_OUTPUT_TYPE_SIMPLE_XML ? "Signature" : "signature";
        list[DLMS_TRANSLATOR_TAGS_INVOCATION_COUNTER] = type == DLMS_TRANSLATOR_OUTPUT_TYPE_SIMPLE_XML ? "InvocationCounter" : "invocation-counter";
        list[DLMS_COMMAND_DATA_NOTIFICATION_CONFIRM] = type == DLMS_TRANSLATOR_OUTPUT_TYPE_SIMPLE_XML ? "DataNotificationConfirm" : "data-notification-confirm";
        list[DLMS_TRANSLATOR_TAGS_PBLOCK] = type == DLMS_TRANSLATOR_OUTPUT_TYPE_SIMPLE_XML ? "PBlock" : "pblock";
        list[(DLMS_COMMAND_SET_RESPONSE << 8) | 4] = type == DLMS_TRANSLATOR_OUTPUT_TYPE_SIMPLE_XML ? "SetResponseWithLastDataBlockWithList" : "set-response-with-last-data-block-with-list";
        static const char* deltaSimple[] = { "Delta-Int8", "Delta-Int16", "Delta-Int32", "Delta-UInt8", "Delta-UInt16", "Delta-UInt32" };
        static const char* deltaStandard[] = { "integer-delta", "long-integer-delta", "double-long-integer-delta", "unsigned-delta", "long-unsigned-delta", "double-long-unsigned-delta" };
        for (unsigned int index = 0; index != 6; ++index)
        {
            list[DATA_TYPE_OFFSET + DLMS_DATA_TYPE_DELTA_INT8 + index] = type == DLMS_TRANSLATOR_OUTPUT_TYPE_SIMPLE_XML ? deltaSimple[index] : deltaStandard[index];
        }
        if (type == DLMS_TRANSLATOR_OUTPUT_TYPE_STANDARD_XML)
        {
            list[DATA_TYPE_OFFSET + DLMS_DATA_TYPE_FLOAT64] = "float64";
        }
        // Simple is not case sensitive.
        bool lowercase = type == DLMS_TRANSLATOR_OUTPUT_TYPE_SIMPLE_XML;
        for (std::map<unsigned long, std::string>::iterator it = list.begin(); it != list.end(); ++it)
        {
            std::string str = it->second;
            if (lowercase)
            {
                std::transform(str.begin(), str.end(), str.begin(), ::tolower);
            }
            if (tagsByName.find(str) == tagsByName.end())
            {
                tagsByName[str] = it->first;
            }
        }
    }

public:
    // Constructor.
    // Translator output type.
    CGXDLMSTranslator(DLMS_TRANSLATOR_OUTPUT_TYPE type = DLMS_TRANSLATOR_OUTPUT_TYPE_SIMPLE_XML);

    /**
   * @return Used security.
   */
    DLMS_SECURITY GetSecurity();

    /**
    * @param value
    *            Used security.
    */
    void SetSecurity(DLMS_SECURITY value);

    /**
     * @return System title.
     */
    CGXByteBuffer& GetSystemTitle();

    /**
    *  @param value System title.
    */
    void SetSystemTitle(CGXByteBuffer& value);


    /*
     * Returns System title.
     */
    CGXByteBuffer& GetServerSystemTitle();

    /*
    *  value: System title.
    */
    void SetServerSystemTitle(CGXByteBuffer& value);

    /*
     * Returns dedicated key.
    */
    CGXByteBuffer& GetDedicatedKey();

    /*
    *  value: Dedicated ky.
    */
    void SetDedicatedKey(CGXByteBuffer& value);


    /**
     * @return Block cipher key.
     */
    CGXByteBuffer& GetBlockCipherKey();

    /**
    *  @param value Block cipher key.
    */
    void SetBlockCipherKey(CGXByteBuffer& value);

    /**
     * @return Authentication key.
     */
    CGXByteBuffer& GetAuthenticationKey();

    /**
     * @param value
     *            Authentication key.
     */
    void SetAuthenticationKey(CGXByteBuffer& value);

    /**
     * @return Frame counter. Invocation counter.
     */
    unsigned long GetFrameCounter();

    void SetFrameCounter(unsigned long value);

    // Convert bytes to xml.
    // value: Bytes to convert.
    // Returns Converted xml.
    int PduToXml(CGXByteBuffer& value, std::string& output)
    {
        return PduToXml(value, m_OmitXmlDeclaration, m_OmitXmlNameSpace, output);
    }

    static DLMS_ERROR_CODE ValueOfErrorCode(
        DLMS_TRANSLATOR_OUTPUT_TYPE type,
        std::string& value);

    static int ErrorCodeToString(
        DLMS_TRANSLATOR_OUTPUT_TYPE type,
        DLMS_ERROR_CODE value,
        std::string& result);

    // Convert data bytes to XML.
    // <param name="data">Data to parse.</param>
    // <param name="xml">Generated xml.</param>
    // <returns>Error code.</returns>
    int DataToXml(CGXByteBuffer& data, std::string& xml);

    /** @brief Encode XML data elements in the selected translator dialect.
     * @param xml XML document; external entities and DTDs are rejected.
     * @param data Receives encoded A-XDR data only on success.
     * @return Zero on success, otherwise a DLMS error code.
     */
    int XmlToData(const std::string& xml, CGXByteBuffer& data);

    /** @brief Encode a translator XML application PDU.
     * @param xml XML document in the selected translator dialect.
     * @param pdu Receives encoded bytes only on success.
     * @return Zero on success, otherwise a DLMS error code.
     */
    int XmlToPdu(const std::string& xml, CGXByteBuffer& pdu);

    /** @brief Encode XML and apply the caller's configured application security.
     * @param xml Translator XML in the selected dialect.
     * @param context Borrowed suite/key/callback configuration.
     * @param pdu Receives encoded and optionally protected application bytes.
     * @return Zero on success, otherwise a DLMS error code.
     */
    int XmlToPdu(const std::string& xml, CGXDLMSTranslatorContext& context, CGXByteBuffer& pdu);

    /** @brief Encode an XML application PDU as an uppercase hex string.
     * @param xml Translator XML document.
     * @param hex Receives hexadecimal PDU on success.
     * @return Zero on success, otherwise a DLMS error code.
     */
    int XmlToHexPdu(const std::string& xml, std::string& hex);

    /** @brief Translate a PDU using caller-owned suite/key/certificate configuration.
     * @param value Encoded PDU, consumed by the decoder.
     * @param context Borrowed synchronous security configuration.
     * @param output Receives translated XML.
     * @return Zero on success, otherwise a DLMS error code.
     */
    int PduToXml(CGXByteBuffer& value, CGXDLMSTranslatorContext& context, std::string& output);

    /** @brief Decode and authenticate a protected PDU using native AES-GCM or a callback.
     * @param value Protected packet, preserved by this operation.
     * @param context Borrowed security configuration and callbacks.
     * @param plain Receives authenticated plaintext only on success.
     * @return Zero on success, otherwise a DLMS error code.
     */
    int DecryptPdu(CGXByteBuffer& value, CGXDLMSTranslatorContext& context, CGXByteBuffer& plain);

    /** @brief Protect an application PDU using native AES-GCM or a callback.
     * @param plain Application PDU, preserved by this operation.
     * @param context Borrowed cipher configuration; counter is incremented on success.
     * @param encrypted Receives protected packet only on success.
     * @return Zero on success, otherwise a DLMS error code.
     */
    int EncryptPdu(CGXByteBuffer& plain, CGXDLMSTranslatorContext& context, CGXByteBuffer& encrypted);

    /** @brief Get the translator XML dialect selected at construction. */
    DLMS_TRANSLATOR_OUTPUT_TYPE GetOutputType();

    /** @brief Get the invocation counter, an alias of GetFrameCounter. */
    unsigned long GetInvocationCounter();

    /** @brief Set the invocation counter, an alias of SetFrameCounter. */
    void SetInvocationCounter(unsigned long value);

    /** @brief Discard accumulated fragmented-message and sequence state. */
    void Clear();

    /** @brief Convert a native DLMS variant to Simple XML.
     * @param value Native value with its DLMS datatype.
     * @param xml Receives XML on success.
     * @return Zero on success, otherwise a DLMS error code.
     */
    static int ValueToXml(CGXDLMSVariant& value, std::string& xml);

    /** @brief Decode Simple XML to a native DLMS variant.
     * @param xml XML containing one DLMS value.
     * @param value Receives the native value on success.
     * @return Zero on success, otherwise a DLMS error code.
     */
    static int XmlToValue(const std::string& xml, CGXDLMSVariant& value);

    /** @brief Split an encoded HDLC server address into logical and physical parts.
     * @param value Encoded server address, at most 28 bits.
     * @param logical Receives logical address.
     * @param physical Receives physical address.
     * @return Zero on success, otherwise INVALID_PARAMETER.
     */
    static int GetLogicalAndPhysicalAddress(unsigned long value, unsigned long& logical, unsigned long& physical);

    /** @brief Extract a PDU from a complete HDLC or wrapper frame.
     * @param value Frame buffer, consumed by the protocol decoder.
     * @param pdu Receives the decoded application bytes on success.
     * @return Zero on success, otherwise a DLMS error code.
     */
    int GetPdu(CGXByteBuffer& value, CGXByteBuffer& pdu);

    /** @brief Extract a PDU using explicit framing, including SMS and raw PDU data.
     * @param value Encoded transport bytes, consumed on success.
     * @param type Selected transport framing; SMS requires explicit selection.
     * @param pdu Receives application bytes on success.
     * @return Zero on success, otherwise a DLMS error code.
     */
    int GetPdu(CGXByteBuffer& value, DLMS_INTERFACE_TYPE type, CGXByteBuffer& pdu);

    /** @brief Translate a complete HDLC or wrapper message to XML.
     * @param value Encoded message, consumed by the protocol decoder.
     * @param output Receives translated XML.
     * @return Zero on success, otherwise a DLMS error code.
     */
    int MessageToXml(CGXByteBuffer& value, std::string& output);

    /** @brief Translate a message using explicitly selected transport framing.
     * @param value Encoded transport bytes, consumed by the decoder.
     * @param type Transport framing, including addressless raw PDU and SMS profiles.
     * @param output Receives message XML.
     * @return Zero on success, otherwise a DLMS error code.
     */
    int MessageToXml(CGXByteBuffer& value, DLMS_INTERFACE_TYPE type, std::string& output);

    /** @brief Translate input and populate decoded command/address/security metadata.
     * @param message Owned receive data and explicit framing; receives XML and metadata.
     * @return Zero on success, otherwise a DLMS error code also stored in message.Error.
     */
    int MessageToXml(CGXDLMSTranslatorMessage& message);

    /** @brief Identify HDLC or IEC 62056 wrapper framing without consuming data.
     * @param value Encoded frame.
     * @param type Receives framing type on success.
     * @return Zero on success, otherwise a DLMS error code.
     */
    static int GetDlmsFraming(CGXByteBuffer& value, DLMS_INTERFACE_TYPE& type);

    /** @brief Locate the next complete HDLC or wrapper frame in a byte stream.
     * @param data Stream buffer; position is left at the matching frame start.
     * @param pdu Receives application bytes on success.
     * @return Zero on success, FALSE when no complete frame is available.
     */
    int FindNextFrame(CGXByteBuffer& data, CGXByteBuffer& pdu);

    /** @brief Locate a complete frame using explicit transport selection and metadata.
     * @param message Receive stream and framing; position is left at the matching frame.
     * @param pdu Receives application bytes on success.
     * @param clientAddress Optional address filter; zero disables this filter.
     * @param serverAddress Optional address filter; zero disables this filter.
     * @return Zero on success, otherwise FALSE or a DLMS error code.
     */
    int FindNextFrame(CGXDLMSTranslatorMessage& message, CGXByteBuffer& pdu,
        unsigned long clientAddress = 0, unsigned long serverAddress = 0);

    /** @brief Read wrapper addresses without changing the input position.
     * @param value Complete wrapper header.
     * @param target Receives destination address.
     * @param source Receives source address.
     * @return Zero on success, otherwise a DLMS error code.
     */
    static int GetWrapperAddressInfo(CGXByteBuffer& value, unsigned long& target, unsigned long& source);

    /** @brief Read HDLC addresses and control byte without consuming input.
     * @param value HDLC frame header beginning with a flag byte.
     * @param target Receives destination address.
     * @param source Receives source address.
     * @param frame Receives control byte.
     * @return Zero on success, otherwise a DLMS error code.
     */
    static int GetHdlcAddressInfo(CGXByteBuffer& value, unsigned long& target, unsigned long& source, unsigned char& frame);

    /** @brief Read transport addresses while preserving the input position.
     * @param type Transport framing to inspect.
     * @param value Encoded transport frame.
     * @param target Receives destination address; zero for addressless transports.
     * @param source Receives source address; zero for addressless transports.
     * @return Zero on success, otherwise a DLMS error code.
     */
    static int GetAddressInfo(DLMS_INTERFACE_TYPE type, CGXByteBuffer& value, unsigned long& target, unsigned long& source);

};
#endif //DLMS_IGNORE_XML_TRANSLATOR
#endif //GXDLMSTRANSLATOR_H
