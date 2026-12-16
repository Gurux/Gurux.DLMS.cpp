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

#include "../include/GXDLMSTranslator.h"
#ifndef DLMS_IGNORE_XML_TRANSLATOR
#include "../include/GXDLMSSettings.h"
#include "../include/GXReplyData.h"
#include "../include/GXAPDU.h"
#include "../include/GXCipher.h"
#include "../include/GXDLMS.h"
#include "../include/GXDLMSLNCommandHandler.h"
#include "../include/GXDLMSSNCommandHandler.h"
#include <cstdlib>
#include <cctype>
#include <cstring>
#include <sstream>
#include "../include/GXEcdsa.h"
#include "../include/GXDLMSSha256.h"
#include "../include/GXDLMSSha384.h"
#include "../include/GXDLMSSecureClient.h"

CGXDLMSTranslatorMessage::CGXDLMSTranslatorMessage(DLMS_INTERFACE_TYPE type) :
    m_InterfaceType(type),
    m_Command(DLMS_COMMAND_NONE),
    m_SourceAddress(0),
    m_TargetAddress(0),
    m_MoreData(DLMS_DATA_REQUEST_TYPES_NONE),
    m_Complete(false),
    m_Error(0)
{
}

const CGXByteBuffer& CGXDLMSTranslatorMessage::GetMessage() const
{
    return m_Message;
}

CGXByteBuffer& CGXDLMSTranslatorMessage::GetMessage()
{
    return m_Message;
}

void CGXDLMSTranslatorMessage::SetMessage(const CGXByteBuffer& value)
{
    m_Message = value;
}

const std::string& CGXDLMSTranslatorMessage::GetXml() const
{
    return m_Xml;
}

std::string& CGXDLMSTranslatorMessage::GetXml()
{
    return m_Xml;
}

void CGXDLMSTranslatorMessage::SetXml(const std::string& value)
{
    m_Xml = value;
}

DLMS_INTERFACE_TYPE CGXDLMSTranslatorMessage::GetInterfaceType() const
{
    return m_InterfaceType;
}

void CGXDLMSTranslatorMessage::SetInterfaceType(DLMS_INTERFACE_TYPE value)
{
    m_InterfaceType = value;
}

DLMS_COMMAND CGXDLMSTranslatorMessage::GetCommand() const
{
    return m_Command;
}

void CGXDLMSTranslatorMessage::SetCommand(DLMS_COMMAND value)
{
    m_Command = value;
}

unsigned long CGXDLMSTranslatorMessage::GetSourceAddress() const
{
    return m_SourceAddress;
}

void CGXDLMSTranslatorMessage::SetSourceAddress(unsigned long value)
{
    m_SourceAddress = value;
}

unsigned long CGXDLMSTranslatorMessage::GetTargetAddress() const
{
    return m_TargetAddress;
}

void CGXDLMSTranslatorMessage::SetTargetAddress(unsigned long value)
{
    m_TargetAddress = value;
}

DLMS_DATA_REQUEST_TYPES CGXDLMSTranslatorMessage::GetMoreData() const
{
    return m_MoreData;
}

void CGXDLMSTranslatorMessage::SetMoreData(DLMS_DATA_REQUEST_TYPES value)
{
    m_MoreData = value;
}

const CGXByteBuffer& CGXDLMSTranslatorMessage::GetSystemTitle() const
{
    return m_SystemTitle;
}

CGXByteBuffer& CGXDLMSTranslatorMessage::GetSystemTitle()
{
    return m_SystemTitle;
}

void CGXDLMSTranslatorMessage::SetSystemTitle(const CGXByteBuffer& value)
{
    m_SystemTitle = value;
}

bool CGXDLMSTranslatorMessage::GetComplete() const
{
    return m_Complete;
}

void CGXDLMSTranslatorMessage::SetComplete(bool value)
{
    m_Complete = value;
}

int CGXDLMSTranslatorMessage::GetError() const
{
    return m_Error;
}

void CGXDLMSTranslatorMessage::SetError(int value)
{
    m_Error = value;
}

namespace
{
    /** @brief Bounded in-memory XML element used by the translator inverse. */
    struct TranslatorElement
    {
        std::string name, value;
        std::map<std::string, std::string> attributes;
        std::vector<TranslatorElement> children;
    };

    /** @brief Remove XML formatting whitespace from a protocol scalar. */
    std::string TranslatorTrim(const std::string& value)
    {
        size_t first = value.find_first_not_of(" \t\r\n");
        size_t last = value.find_last_not_of(" \t\r\n");
        return first == std::string::npos ? "" : value.substr(first, last - first + 1);
    }

    /** @brief Locate an HDLC control command inside an optional transport/PDU wrapper. */
    const TranslatorElement* TranslatorControl(const TranslatorElement& node, unsigned char& command)
    {
        std::string name = node.name;
        std::transform(name.begin(), name.end(), name.begin(), ::tolower);
        if (name == "snrm" || name == "ua" || name == "disconnectrequest" || name == "disconnect-request" || name == "disc")
        {
            command = name == "snrm" ? DLMS_COMMAND_SNRM : name == "ua" ? DLMS_COMMAND_UA : DLMS_COMMAND_DISCONNECT_REQUEST;
            return &node;
        }
        for (size_t pos = 0; pos < node.children.size(); ++pos)
        {
            const TranslatorElement* result = TranslatorControl(node.children[pos], command);
            if (result != NULL) { return result; }
        }
        return NULL;
    }

    /** @brief Build an unambiguous datatype dictionary, independent of PDU field aliases. */
    void TranslatorDataTags(DLMS_TRANSLATOR_OUTPUT_TYPE type, std::map<std::string, unsigned long>& tags)
    {
        std::map<unsigned long, std::string> values;
        if (type == DLMS_TRANSLATOR_OUTPUT_TYPE_SIMPLE_XML)
        {
            CTranslatorSimpleTags::GetDataTypeTags(values);
        }
        else
        {
            CTranslatorStandardTags::GetDataTypeTags(values);
            values[DATA_TYPE_OFFSET + DLMS_DATA_TYPE_FLOAT64] = "float64";
        }
        for (std::map<unsigned long, std::string>::iterator it = values.begin(); it != values.end(); ++it)
        {
            std::string name = it->second;
            if (type == DLMS_TRANSLATOR_OUTPUT_TYPE_SIMPLE_XML)
            {
                std::transform(name.begin(), name.end(), name.begin(), ::tolower);
            }
            tags[name] = it->first;
        }
        static const char* simpleDelta[] = { "delta-int8", "delta-int16", "delta-int32", "delta-uint8", "delta-uint16", "delta-uint32" };
        static const char* standardDelta[] = { "integer-delta", "long-integer-delta", "double-long-integer-delta", "unsigned-delta", "long-unsigned-delta", "double-long-unsigned-delta" };
        for (unsigned int index = 0; index != 6; ++index)
        {
            tags[type == DLMS_TRANSLATOR_OUTPUT_TYPE_SIMPLE_XML ? simpleDelta[index] : standardDelta[index]] =
                DATA_TYPE_OFFSET + DLMS_DATA_TYPE_DELTA_INT8 + index;
        }
    }

    /** @brief Parse translator XML without resolving DTDs or external entities. */
    class TranslatorXmlReader
    {
        const std::string& m_Text;
        size_t m_Position;
        /** @brief Decode XML character references; external entities are never expanded. */
        bool Decode(const std::string& text, std::string& value)
        {
            for (size_t pos = 0; pos < text.size(); ++pos)
            {
                if (text[pos] != '&')
                {
                    if ((unsigned char)text[pos] < 32 && text[pos] != '\r' && text[pos] != '\n' && text[pos] != '\t')
                    {
                        return false;
                    }
                    value += text[pos];
                    continue;
                }
                size_t end = text.find(';', pos + 1);
                if (end == std::string::npos) { return false; }
                std::string entity = text.substr(pos + 1, end - pos - 1);
                if (entity == "lt") { value += '<'; }
                else if (entity == "gt") { value += '>'; }
                else if (entity == "quot") { value += '"'; }
                else if (entity == "apos") { value += '\''; }
                else if (entity == "amp") { value += '&'; }
                else if (!entity.empty() && entity[0] == '#')
                {
                    unsigned long character = 0;
                    size_t first = entity.size() > 1 && entity[1] == 'x' ? 2 : 1;
                    unsigned int base = first == 2 ? 16 : 10;
                    if (first == entity.size()) { return false; }
                    for (size_t index = first; index < entity.size(); ++index)
                    {
                        unsigned int digit = entity[index] >= '0' && entity[index] <= '9' ? entity[index] - '0' :
                            entity[index] >= 'A' && entity[index] <= 'F' ? entity[index] - 'A' + 10 :
                            entity[index] >= 'a' && entity[index] <= 'f' ? entity[index] - 'a' + 10 : 255;
                        if (digit >= base || character > (0x10FFFF - digit) / base) { return false; }
                        character = character * base + digit;
                    }
                    if ((character < 32 && character != 9 && character != 10 && character != 13) ||
                        (character >= 0xD800 && character <= 0xDFFF) || character == 0xFFFE || character == 0xFFFF)
                    {
                        return false;
                    }
                    if (character < 0x80) { value += (char)character; }
                    else if (character < 0x800)
                    {
                        value += (char)(0xC0 | (character >> 6));
                        value += (char)(0x80 | (character & 63));
                    }
                    else if (character < 0x10000)
                    {
                        value += (char)(0xE0 | (character >> 12));
                        value += (char)(0x80 | ((character >> 6) & 63));
                        value += (char)(0x80 | (character & 63));
                    }
                    else
                    {
                        value += (char)(0xF0 | (character >> 18));
                        value += (char)(0x80 | ((character >> 12) & 63));
                        value += (char)(0x80 | ((character >> 6) & 63));
                        value += (char)(0x80 | (character & 63));
                    }
                }
                else { return false; }
                pos = end;
            }
            return true;
        }
        /** @brief Skip XML layout whitespace without consuming character data. */
        void Space()
        {
            while (m_Position < m_Text.size() && isspace((unsigned char)m_Text[m_Position]))
            {
                ++m_Position;
            }
        }
        /** @brief Skip one processing instruction or comment with a required terminator. */
        bool Skip(const char* begin, const char* end)
        {
            if (m_Text.compare(m_Position, strlen(begin), begin) != 0)
            {
                return false;
            }
            size_t pos = m_Text.find(end, m_Position + strlen(begin));
            if (pos == std::string::npos)
            {
                m_Position = m_Text.size();
                return false;
            }
            m_Position = pos + strlen(end);
            return true;
        }
        /** @brief Read an element/attribute identifier, retaining namespace prefixes. */
        std::string Name()
        {
            size_t first = m_Position;
            while (m_Position < m_Text.size())
            {
                char ch = m_Text[m_Position];
                if (!isalnum((unsigned char)ch) && ch != ':' && ch != '_' && ch != '-' && ch != '.')
                {
                    break;
                }
                ++m_Position;
            }
            return m_Text.substr(first, m_Position - first);
        }
    public:
        /** @brief Borrow XML text for the lifetime of this synchronous reader. */
        TranslatorXmlReader(const std::string& text) : m_Text(text), m_Position(0) {}
        /** @brief Parse one element; reject nesting deeper than 64 elements. */
        bool Element(TranslatorElement& node, unsigned int depth)
        {
            if (depth > 64)
            {
                return false;
            }
            Space();
            while (Skip("<?", "?>") || Skip("<!--", "-->"))
            {
                Space();
            }
            if (m_Position >= m_Text.size() || m_Text[m_Position++] != '<')
            {
                return false;
            }
            std::string fullName = Name();
            if (fullName.empty())
            {
                return false;
            }
            size_t colon = fullName.find(':');
            node.name = fullName.substr(colon == std::string::npos ? 0 : colon + 1);
            for (;;)
            {
                Space();
                if (m_Text.compare(m_Position, 2, "/>") == 0)
                {
                    m_Position += 2;
                    return true;
                }
                if (m_Position >= m_Text.size())
                {
                    return false;
                }
                if (m_Text[m_Position] == '>')
                {
                    ++m_Position;
                    break;
                }
                std::string attr = Name();
                Space();
                if (attr.empty() || m_Position >= m_Text.size() || m_Text[m_Position++] != '=')
                {
                    return false;
                }
                Space();
                if (m_Position >= m_Text.size() || (m_Text[m_Position] != '"' && m_Text[m_Position] != '\''))
                {
                    return false;
                }
                char quote = m_Text[m_Position++];
                size_t end = m_Text.find(quote, m_Position);
                if (end == std::string::npos)
                {
                    return false;
                }
                if (attr == "Value" || attr == "value")
                {
                    if (!Decode(m_Text.substr(m_Position, end - m_Position), node.value)) { return false; }
                }
                if (node.attributes.find(attr) != node.attributes.end()) { return false; }
                node.attributes[attr] = m_Text.substr(m_Position, end - m_Position);
                m_Position = end + 1;
            }
            for (;;)
            {
                if (m_Position >= m_Text.size())
                {
                    return false;
                }
                if (Skip("<!--", "-->"))
                {
                    continue;
                }
                if (m_Text.compare(m_Position, 9, "<![CDATA[") == 0)
                {
                    size_t end = m_Text.find("]]>", m_Position + 9);
                    if (end == std::string::npos) { return false; }
                    node.value += m_Text.substr(m_Position + 9, end - m_Position - 9);
                    m_Position = end + 3;
                    continue;
                }
                if (m_Text.compare(m_Position, 2, "</") == 0)
                {
                    m_Position += 2;
                    if (Name() != fullName)
                    {
                        return false;
                    }
                    Space();
                    return m_Position < m_Text.size() && m_Text[m_Position++] == '>';
                }
                if (m_Text[m_Position] == '<')
                {
                    TranslatorElement child;
                    if (!Element(child, depth + 1))
                    {
                        return false;
                    }
                    node.children.push_back(child);
                }
                else
                {
                    size_t end = m_Text.find('<', m_Position);
                    if (end == std::string::npos)
                    {
                        return false;
                    }
                    if (!Decode(m_Text.substr(m_Position, end - m_Position), node.value)) { return false; }
                    m_Position = end;
                }
            }
        }
        /** @brief Require a complete XML document with no additional roots. */
        bool Finished()
        {
            for (;;)
            {
                Space();
                if (m_Position == m_Text.size()) { return true; }
                if (m_Text.compare(m_Position, 4, "<!--") == 0)
                {
                    if (!Skip("<!--", "-->")) { return false; }
                }
                else if (m_Text.compare(m_Position, 2, "<?") == 0)
                {
                    if (!Skip("<?", "?>")) { return false; }
                }
                else { return false; }
            }
        }
    };

    /** @brief Encode a compact-array descriptor and collect its scalar row columns. */
    int EncodeTranslatorDescription(const TranslatorElement& node,
        const std::map<std::string, unsigned long>& tags, bool simple,
        CGXByteBuffer& descriptor, std::vector<TranslatorElement>& leaves)
    {
        std::string name = node.name;
        if (simple) { std::transform(name.begin(), name.end(), name.begin(), ::tolower); }
        std::map<std::string, unsigned long>::const_iterator item = tags.find(name);
        if (item == tags.end() || item->second < DATA_TYPE_OFFSET || item->second > DATA_TYPE_OFFSET + 255)
        {
            return DLMS_ERROR_CODE_INVALID_PARAMETER;
        }
        unsigned char type = (unsigned char)(item->second - DATA_TYPE_OFFSET);
        descriptor.SetUInt8(type);
        if (type == DLMS_DATA_TYPE_ARRAY || type == DLMS_DATA_TYPE_STRUCTURE)
        {
            if (node.children.empty() || node.children.size() > 65535) { return DLMS_ERROR_CODE_INVALID_PARAMETER; }
            if (type == DLMS_DATA_TYPE_ARRAY) { descriptor.SetUInt16((unsigned short)node.children.size()); }
            else { GXHelpers::SetObjectCount((unsigned long)node.children.size(), descriptor); }
            CGXByteBuffer first;
            for (size_t pos = 0; pos < node.children.size(); ++pos)
            {
                CGXByteBuffer child;
                int ret = EncodeTranslatorDescription(node.children[pos], tags, simple, child, leaves);
                if (ret != 0) { return ret; }
                if (type == DLMS_DATA_TYPE_ARRAY)
                {
                    if (pos == 0)
                    {
                        first.Set(child.GetData(), child.GetSize());
                        descriptor.Set(child.GetData(), child.GetSize());
                    }
                    else if (first.ToHexString(false) != child.ToHexString(false))
                    {
                        return DLMS_ERROR_CODE_INVALID_PARAMETER;
                    }
                }
                else { descriptor.Set(child.GetData(), child.GetSize()); }
            }
        }
        else
        {
            if (!node.children.empty() || type == DLMS_DATA_TYPE_COMPACT_ARRAY) { return DLMS_ERROR_CODE_INVALID_PARAMETER; }
            leaves.push_back(node);
        }
        return 0;
    }

    /** @brief Encode one scalar or recursively nested A-XDR value. */
    int EncodeTranslatorData(const TranslatorElement& node,
        const std::map<std::string, unsigned long>& tags, bool simple, bool hex,
        bool stringAsHex, CGXByteBuffer& data)
    {
        std::string name = node.name;
        if (simple)
        {
            std::transform(name.begin(), name.end(), name.begin(), ::tolower);
        }
        std::map<std::string, unsigned long>::const_iterator it = tags.find(name);
        if (it == tags.end() || it->second < DATA_TYPE_OFFSET || it->second > DATA_TYPE_OFFSET + 255)
        {
            return DLMS_ERROR_CODE_INVALID_PARAMETER;
        }
        unsigned int type = (unsigned int)(it->second - DATA_TYPE_OFFSET);
        data.SetUInt8((unsigned char)type);
        if (type == DLMS_DATA_TYPE_COMPACT_ARRAY)
        {
            if (node.children.size() != 2 || node.children[0].children.empty())
            {
                return DLMS_ERROR_CODE_INVALID_PARAMETER;
            }
            const std::vector<TranslatorElement>& description = node.children[0].children;
            std::vector<TranslatorElement> leaves;
            if (description.size() > 1 || !description[0].children.empty())
            {
                data.SetUInt8(DLMS_DATA_TYPE_STRUCTURE);
                GXHelpers::SetObjectCount((unsigned long)description.size(), data);
            }
            for (size_t pos = 0; pos < description.size(); ++pos)
            {
                int ret = EncodeTranslatorDescription(description[pos], tags, simple, data, leaves);
                if (ret != 0) { return ret; }
            }
            CGXByteBuffer contents;
            if (!simple)
            {
                std::string digits;
                const std::string& value = node.children[1].value;
                for (size_t pos = 0; pos < value.size(); ++pos)
                {
                    if (!isspace((unsigned char)value[pos]))
                    {
                        if (!isxdigit((unsigned char)value[pos])) { return DLMS_ERROR_CODE_INVALID_PARAMETER; }
                        digits += value[pos];
                    }
                }
                if (digits.size() % 2 != 0) { return DLMS_ERROR_CODE_INVALID_PARAMETER; }
                contents.SetHexString(digits);
            }
            else
            {
                std::istringstream lines(node.children[1].value);
                std::string line;
                while (std::getline(lines, line))
                {
                    line = TranslatorTrim(line);
                    if (line.empty()) { continue; }
                    size_t first = 0;
                    for (size_t pos = 0; pos < leaves.size(); ++pos)
                    {
                        size_t end = line.find(';', first);
                        if ((pos + 1 < leaves.size()) != (end != std::string::npos))
                        {
                            return DLMS_ERROR_CODE_INVALID_PARAMETER;
                        }
                        TranslatorElement scalar = leaves[pos];
                        scalar.value = line.substr(first, end == std::string::npos ? std::string::npos : end - first);
                        CGXByteBuffer encoded;
                        int ret = EncodeTranslatorData(scalar, tags, simple, false, false, encoded);
                        if (ret != 0) { return ret; }
                        contents.Set(&encoded, 1, encoded.GetSize() - 1);
                        first = end + 1;
                    }
                }
            }
            GXHelpers::SetObjectCount(contents.GetSize(), data);
            return data.Set(&contents);
        }
        if (type == DLMS_DATA_TYPE_ARRAY || type == DLMS_DATA_TYPE_STRUCTURE)
        {
            GXHelpers::SetObjectCount((unsigned long)node.children.size(), data);
            for (size_t pos = 0; pos != node.children.size(); ++pos)
            {
                int ret = EncodeTranslatorData(node.children[pos], tags, simple, hex, stringAsHex, data);
                if (ret != 0)
                {
                    return ret;
                }
            }
            return 0;
        }
        if (!node.children.empty())
        {
            return DLMS_ERROR_CODE_INVALID_PARAMETER;
        }
        std::string value = node.value;
        size_t first = value.find_first_not_of(" \t\r\n");
        size_t last = value.find_last_not_of(" \t\r\n");
        if (type != DLMS_DATA_TYPE_STRING && type != DLMS_DATA_TYPE_STRING_UTF8)
        {
            value = first == std::string::npos ? "" : value.substr(first, last - first + 1);
        }
        if (type == DLMS_DATA_TYPE_NONE)
        {
            return value.empty() ? 0 : DLMS_ERROR_CODE_INVALID_PARAMETER;
        }
        if (type == DLMS_DATA_TYPE_BIT_STRING)
        {
            GXHelpers::SetObjectCount((unsigned long)value.size(), data);
            for (size_t pos = 0; pos < value.size(); pos += 8)
            {
                unsigned char bits = 0;
                for (size_t bit = 0; bit != 8 && pos + bit < value.size(); ++bit)
                {
                    if (value[pos + bit] != '0' && value[pos + bit] != '1')
                    {
                        return DLMS_ERROR_CODE_INVALID_PARAMETER;
                    }
                    bits |= (value[pos + bit] - '0') << (7 - bit);
                }
                data.SetUInt8(bits);
            }
            return 0;
        }
        if (type == DLMS_DATA_TYPE_OCTET_STRING || type == DLMS_DATA_TYPE_DATE ||
            type == DLMS_DATA_TYPE_DATETIME || type == DLMS_DATA_TYPE_TIME ||
            type == DLMS_DATA_TYPE_FLOAT32 || type == DLMS_DATA_TYPE_FLOAT64 ||
            ((type == DLMS_DATA_TYPE_STRING || type == DLMS_DATA_TYPE_STRING_UTF8) && stringAsHex))
        {
            std::string digits;
            for (size_t pos = 0; pos < value.size(); ++pos)
            {
                if (!isspace((unsigned char)value[pos]))
                {
                    if (!isxdigit((unsigned char)value[pos]))
                    {
                        return DLMS_ERROR_CODE_INVALID_PARAMETER;
                    }
                    digits += value[pos];
                }
            }
            size_t length = digits.size() / 2;
            if (digits.size() % 2 != 0 || (type == DLMS_DATA_TYPE_DATE && length != 5) ||
                (type == DLMS_DATA_TYPE_DATETIME && length != 12) ||
                ((type == DLMS_DATA_TYPE_TIME || type == DLMS_DATA_TYPE_FLOAT32) && length != 4) ||
                (type == DLMS_DATA_TYPE_FLOAT64 && length != 8))
            {
                return DLMS_ERROR_CODE_INVALID_PARAMETER;
            }
            if (type == DLMS_DATA_TYPE_OCTET_STRING || type == DLMS_DATA_TYPE_STRING || type == DLMS_DATA_TYPE_STRING_UTF8)
            {
                GXHelpers::SetObjectCount((unsigned long)length, data);
            }
            CGXByteBuffer bytes;
            bytes.SetHexString(digits);
            return data.Set(&bytes);
        }
        if (type == DLMS_DATA_TYPE_STRING || type == DLMS_DATA_TYPE_STRING_UTF8)
        {
            GXHelpers::SetObjectCount((unsigned long)value.size(), data);
            return data.Set((const unsigned char*)value.data(), (unsigned long)value.size());
        }
        unsigned int width = 0;
        switch (type)
        {
        case DLMS_DATA_TYPE_BOOLEAN:
            if (value == "true") { value = "1"; }
            if (value == "false") { value = "0"; }
            // Fall through.
        case DLMS_DATA_TYPE_INT8:
        case DLMS_DATA_TYPE_DELTA_INT8:
        case DLMS_DATA_TYPE_DELTA_UINT8:
        case DLMS_DATA_TYPE_UINT8:
        case DLMS_DATA_TYPE_ENUM:
        case DLMS_DATA_TYPE_BINARY_CODED_DESIMAL: width = 1; break;
        case DLMS_DATA_TYPE_INT16:
        case DLMS_DATA_TYPE_DELTA_INT16:
        case DLMS_DATA_TYPE_DELTA_UINT16:
        case DLMS_DATA_TYPE_UINT16: width = 2; break;
        case DLMS_DATA_TYPE_INT32:
        case DLMS_DATA_TYPE_DELTA_INT32:
        case DLMS_DATA_TYPE_DELTA_UINT32:
        case DLMS_DATA_TYPE_UINT32: width = 4; break;
        case DLMS_DATA_TYPE_INT64:
        case DLMS_DATA_TYPE_UINT64: width = 8; break;
        default: return DLMS_ERROR_CODE_INVALID_PARAMETER;
        }
        bool negative = !value.empty() && value[0] == '-';
        bool signedType = type == DLMS_DATA_TYPE_INT8 || type == DLMS_DATA_TYPE_INT16 ||
            type == DLMS_DATA_TYPE_INT32 || type == DLMS_DATA_TYPE_INT64 ||
            type == DLMS_DATA_TYPE_DELTA_INT8 || type == DLMS_DATA_TYPE_DELTA_INT16 || type == DLMS_DATA_TYPE_DELTA_INT32;
        if (negative && !signedType) { return DLMS_ERROR_CODE_INVALID_PARAMETER; }
        // Accumulate in network-order octets so 64-bit values need no C++11 integer type.
        unsigned char number[8] = { 0, 0, 0, 0, 0, 0, 0, 0 };
        unsigned int base = hex ? 16 : 10;
        size_t pos = negative ? 1 : 0;
        if (pos == value.size())
        {
            return DLMS_ERROR_CODE_INVALID_PARAMETER;
        }
        for (; pos < value.size(); ++pos)
        {
            unsigned int digit = value[pos] >= '0' && value[pos] <= '9' ? value[pos] - '0' :
                value[pos] >= 'a' && value[pos] <= 'f' ? value[pos] - 'a' + 10 :
                value[pos] >= 'A' && value[pos] <= 'F' ? value[pos] - 'A' + 10 : 255;
            if (digit >= base)
            {
                return DLMS_ERROR_CODE_INVALID_PARAMETER;
            }
            unsigned int carry = digit;
            for (unsigned int index = width; index != 0; --index)
            {
                carry += number[index - 1] * base;
                number[index - 1] = (unsigned char)carry;
                carry >>= 8;
            }
            if (carry != 0) { return DLMS_ERROR_CODE_INVALID_PARAMETER; }
        }
        if (type == DLMS_DATA_TYPE_BOOLEAN && number[0] > 1)
        {
            return DLMS_ERROR_CODE_INVALID_PARAMETER;
        }
        if (signedType && (negative || !hex) && number[0] >= 0x80)
        {
            if (!negative || number[0] != 0x80) { return DLMS_ERROR_CODE_INVALID_PARAMETER; }
            for (unsigned int index = 1; index < width; ++index)
            {
                if (number[index] != 0) { return DLMS_ERROR_CODE_INVALID_PARAMETER; }
            }
        }
        if (negative)
        {
            unsigned int carry = 1;
            for (unsigned int index = width; index != 0; --index)
            {
                carry += number[index - 1] ^ 0xFF;
                number[index - 1] = (unsigned char)carry;
                carry >>= 8;
            }
        }
        return data.Set(number, width);
    }
}

namespace
{
    /** @brief Encode protocol XML using the same numeric tag dictionary as the decoder. */
    class TranslatorPduEncoder
    {
        const std::map<std::string, unsigned long>& m_Tags;
        DLMS_TRANSLATOR_OUTPUT_TYPE m_Type;
        bool m_Hex, m_StringAsHex;
        /** @brief Resolve a dialect-specific element name, preserving standard XML case. */
        unsigned long Id(const TranslatorElement& node) const
        {
            std::string name = node.name;
            if (m_Type == DLMS_TRANSLATOR_OUTPUT_TYPE_SIMPLE_XML)
            {
                std::transform(name.begin(), name.end(), name.begin(), ::tolower);
            }
            std::map<std::string, unsigned long>::const_iterator it = m_Tags.find(name);
            return it == m_Tags.end() ? (unsigned long)-1 : it->second;
        }
        /** @brief Encode a one-, two- or four-octet protocol integer with overflow checking. */
        int Number(const TranslatorElement& node, unsigned int width, CGXByteBuffer& data, bool signedValue = false)
        {
            TranslatorElement scalar = node;
            unsigned long id = DATA_TYPE_OFFSET + (width == 1 ? DLMS_DATA_TYPE_UINT8 :
                width == 2 ? DLMS_DATA_TYPE_UINT16 : DLMS_DATA_TYPE_UINT32);
            if (signedValue && !TranslatorTrim(scalar.value).empty() && TranslatorTrim(scalar.value)[0] == '-')
            {
                id = DATA_TYPE_OFFSET + DLMS_DATA_TYPE_INT16;
            }
            std::map<std::string, unsigned long> tags;
            tags[scalar.name] = id;
            CGXByteBuffer encoded;
            int ret = EncodeTranslatorData(scalar, tags, false, m_Hex, false, encoded);
            if (ret == 0)
            {
                ret = data.Set(&encoded, 1, width);
            }
            return ret;
        }
        /** @brief Test whether a protocol option occurs in a bounded parsed subtree. */
        bool Has(const TranslatorElement& node, unsigned long id)
        {
            for (size_t pos = 0; pos < node.children.size(); ++pos)
            {
                if (Id(node.children[pos]) == id || Has(node.children[pos], id)) { return true; }
            }
            return false;
        }
        /** @brief Locate a direct protocol field by its dictionary identifier. */
        const TranslatorElement* Field(const TranslatorElement& node, unsigned long id)
        {
            for (size_t pos = 0; pos < node.children.size(); ++pos)
            {
                if (Id(node.children[pos]) == id) { return &node.children[pos]; }
            }
            return NULL;
        }
        /** @brief Encode a definite-length hexadecimal octet-string field. */
        int Octets(const TranslatorElement* node, CGXByteBuffer& data)
        {
            if (node == NULL || !node->children.empty()) { return DLMS_ERROR_CODE_INVALID_PARAMETER; }
            std::string hex = TranslatorTrim(node->value);
            if (hex.size() % 2 != 0) { return DLMS_ERROR_CODE_INVALID_PARAMETER; }
            for (size_t pos = 0; pos < hex.size(); ++pos)
            {
                if (!isxdigit((unsigned char)hex[pos])) { return DLMS_ERROR_CODE_INVALID_PARAMETER; }
            }
            CGXByteBuffer bytes;
            bytes.SetHexString(hex);
            GXHelpers::SetObjectCount(bytes.GetSize(), data);
            return data.Set(bytes.GetData(), bytes.GetSize());
        }
        /** @brief Encode ordered protocol fields and normalize repeated first-block descriptors. */
        int Children(const TranslatorElement& node, CGXByteBuffer& data, unsigned long command)
        {
            bool attributeWritten = false;
            for (size_t pos = 0; pos < node.children.size(); ++pos)
            {
                if (Id(node.children[pos]) == DLMS_TRANSLATOR_TAGS_ATTRIBUTE_DESCRIPTOR)
                {
                    // Some reference encoders repeat the descriptor after a first SET block.
                    if (attributeWritten && command == DLMS_COMMAND_SET_REQUEST && Has(node, DLMS_TRANSLATOR_TAGS_DATA_BLOCK)) { continue; }
                    attributeWritten = true;
                }
                int ret = Encode(node.children[pos], data, command);
                if (ret != 0) { return ret; }
                if (Id(node.children[pos]) == DLMS_TRANSLATOR_TAGS_ATTRIBUTE_DESCRIPTOR &&
                    pos + 1 < node.children.size() && Id(node.children[pos + 1]) == DLMS_TRANSLATOR_TAGS_ACCESS_SELECTION)
                {
                    data.SetSize(data.GetSize() - 1);
                }
            }
            return 0;
        }
        /** @brief Append a BER tag and definite length with its encoded content. */
        int Ber(unsigned char tag, CGXByteBuffer& content, CGXByteBuffer& data)
        {
            data.SetUInt8(tag);
            GXHelpers::SetObjectCount(content.GetSize(), data);
            return data.Set(&content);
        }
        /** @brief Encode one ACSE association field and its ASN.1 wrapping. */
        int Association(const TranslatorElement& node, CGXByteBuffer& data, unsigned long command)
        {
            unsigned long id = Id(node);
            if (node.name == "result") { id = TRANSLATOR_GENERAL_TAGS_ASSOCIATION_RESULT; }
            CGXByteBuffer content, wrapped;
            int ret = 0;
            unsigned char tag = (unsigned char)id;
            switch (id)
            {
            case TRANSLATOR_GENERAL_TAGS_APPLICATION_CONTEXT_NAME:
            {
                unsigned char context = node.value == "LN" ? 1 : node.value == "SN" ? 2 :
                    node.value == "LN_WITH_CIPHERING" ? 3 : node.value == "SN_WITH_CIPHERING" ? 4 : 0;
                if (context == 0)
                {
                    CGXByteBuffer number;
                    ret = Number(node, 1, number);
                    if (ret != 0 || number.GetData()[0] < 1 || number.GetData()[0] > 4)
                    {
                        return DLMS_ERROR_CODE_INVALID_PARAMETER;
                    }
                    context = number.GetData()[0];
                }
                content.SetHexString2("608574050801");
                content.SetUInt8(context);
                Ber(6, content, wrapped);
                return Ber(0xA1, wrapped, data);
            }
            case TRANSLATOR_GENERAL_TAGS_ASSOCIATION_RESULT:
                ret = Number(node, 1, content);
                Ber(2, content, wrapped);
                break;
            case TRANSLATOR_GENERAL_TAGS_RESULT_SOURCE_DIAGNOSTIC:
                if (node.children.size() != 1) { return DLMS_ERROR_CODE_INVALID_PARAMETER; }
                ret = Number(node.children[0], 1, content);
                Ber(2, content, wrapped);
                content.Clear();
                Ber(Id(node.children[0]) == TRANSLATOR_GENERAL_TAGS_ACSE_SERVICE_USER ? 0xA1 : 0xA2, wrapped, content);
                wrapped.Clear();
                wrapped.Set(&content);
                break;
            case TRANSLATOR_GENERAL_TAGS_SENDER_ACSE_REQUIREMENTS:
            case TRANSLATOR_GENERAL_TAGS_RESPONDER_ACSE_REQUIREMENT:
                wrapped.SetUInt8(7);
                wrapped.SetUInt8(0x80);
                break;
            case TRANSLATOR_GENERAL_TAGS_CALLING_MECHANISM_NAME:
            case TRANSLATOR_GENERAL_TAGS_RESPONDING_MECHANISM_NAME:
            {
                static const char* mechanisms[] = { "None", "Low", "High", "HighMD5", "HighSHA1", "HighGMAC", "HighSHA256", "HighECDSA" };
                unsigned int mechanism = 8;
                for (unsigned int pos = 0; pos != 8; ++pos)
                {
                    if (node.value == mechanisms[pos]) { mechanism = pos; break; }
                }
                if (mechanism == 8)
                {
                    ret = Number(node, 1, content);
                    if (ret != 0 || content.GetData()[0] > 7) { return DLMS_ERROR_CODE_INVALID_PARAMETER; }
                    mechanism = content.GetData()[0];
                }
                wrapped.SetHexString2("608574050802");
                wrapped.SetUInt8((unsigned char)mechanism);
                tag = command == DLMS_COMMAND_AARQ ? 0x8B : 0x89;
                break;
            }
            case DLMS_COMMAND_INITIATE_REQUEST:
            case DLMS_COMMAND_INITIATE_RESPONSE:
                if (node.name == "user-information" && node.children.empty())
                {
                    std::string hex = TranslatorTrim(node.value);
                    if (hex.size() % 2 != 0) { return DLMS_ERROR_CODE_INVALID_PARAMETER; }
                    for (size_t pos = 0; pos < hex.size(); ++pos)
                    {
                        if (!isxdigit((unsigned char)hex[pos])) { return DLMS_ERROR_CODE_INVALID_PARAMETER; }
                    }
                    content.SetHexString(hex);
                }
                else { ret = Encode(node, content, 0); }
                Ber(4, content, wrapped);
                tag = 0xBE;
                break;
            case TRANSLATOR_GENERAL_TAGS_CALLING_AUTHENTICATION:
            case TRANSLATOR_GENERAL_TAGS_RESPONDING_AUTHENTICATION:
            case TRANSLATOR_GENERAL_TAGS_CALLING_AP_TITLE:
            case TRANSLATOR_GENERAL_TAGS_RESPONDING_AP_TITLE:
            {
                std::string hex = TranslatorTrim(node.children.empty() ? node.value : node.children[0].value);
                if (hex.size() % 2 != 0) { return DLMS_ERROR_CODE_INVALID_PARAMETER; }
                for (size_t pos = 0; pos < hex.size(); ++pos)
                {
                    if (!isxdigit((unsigned char)hex[pos])) { return DLMS_ERROR_CODE_INVALID_PARAMETER; }
                }
                content.SetHexString(hex);
                bool auth = id == TRANSLATOR_GENERAL_TAGS_CALLING_AUTHENTICATION || id == TRANSLATOR_GENERAL_TAGS_RESPONDING_AUTHENTICATION;
                Ber(auth ? 0x80 : 4, content, wrapped);
                if (auth) { tag = command == DLMS_COMMAND_AARQ ? 0xAC : 0xAA; }
                break;
            }
            default: return DLMS_ERROR_CODE_INVALID_PARAMETER;
            }
            return ret == 0 ? Ber(tag, wrapped, data) : ret;
        }
    public:
        /** @brief Borrow the selected translator dictionary for synchronous encoding. */
        TranslatorPduEncoder(const std::map<std::string, unsigned long>& tags,
            DLMS_TRANSLATOR_OUTPUT_TYPE type, bool hex, bool stringAsHex) :
            m_Tags(tags), m_Type(type), m_Hex(hex), m_StringAsHex(stringAsHex) {}
        /** @brief Encode one command or field using its enclosing command's wire grammar. */
        int Encode(const TranslatorElement& node, CGXByteBuffer& data, unsigned long command)
        {
            if (node.name == "xDLMS-APDU" || node.name == "aCSE-APDU")
            {
                return node.children.size() == 1 ? Children(node, data, command) : DLMS_ERROR_CODE_INVALID_PARAMETER;
            }
            unsigned long id = Id(node);
            if (id >= DATA_TYPE_OFFSET && id < DATA_TYPE_OFFSET + 256)
            {
                return EncodeTranslatorData(node, m_Tags,
                    m_Type == DLMS_TRANSLATOR_OUTPUT_TYPE_SIMPLE_XML, m_Hex, m_StringAsHex, data);
            }
            if (id == (unsigned long)-1)
            {
                return DLMS_ERROR_CODE_INVALID_PARAMETER;
            }
            if (id == DLMS_COMMAND_GET_REQUEST || id == DLMS_COMMAND_SET_REQUEST ||
                id == DLMS_COMMAND_METHOD_REQUEST || id == DLMS_COMMAND_GET_RESPONSE ||
                id == DLMS_COMMAND_SET_RESPONSE || id == DLMS_COMMAND_METHOD_RESPONSE)
            {
                if (node.children.size() != 1) { return DLMS_ERROR_CODE_INVALID_PARAMETER; }
                data.SetUInt8((unsigned char)id);
                return Children(node, data, id);
            }
            if ((id >> 8) == command && command >= DLMS_COMMAND_GET_REQUEST)
            {
                unsigned char subtype = (unsigned char)id;
                if (command == DLMS_COMMAND_SET_RESPONSE && subtype == DLMS_SET_RESPONSE_TYPE_WITH_LIST &&
                    Has(node, DLMS_TRANSLATOR_TAGS_BLOCK_NUMBER)) { return DLMS_ERROR_CODE_INVALID_PARAMETER; }
                data.SetUInt8(subtype);
                int ret = Children(node, data, command);
                if (ret == 0 && command == DLMS_COMMAND_METHOD_REQUEST && subtype == 1 &&
                    !Has(node, DLMS_TRANSLATOR_TAGS_METHOD_INVOCATION_PARAMETERS))
                {
                    ret = data.SetUInt8(0);
                }
                if (ret == 0 && command == DLMS_COMMAND_METHOD_RESPONSE && subtype == 1 &&
                    !Has(node, DLMS_TRANSLATOR_TAGS_RETURN_PARAMETERS))
                {
                    ret = data.SetUInt8(0);
                }
                return ret;
            }
            if ((id >> 8) == DLMS_COMMAND_ACCESS_REQUEST && command == DLMS_COMMAND_ACCESS_RESPONSE)
            {
                data.SetUInt8((unsigned char)id);
                return Children(node, data, command);
            }
            switch (id)
            {
            case DLMS_COMMAND_GENERAL_CIPHERING:
            case 0xDF:
            {
                const TranslatorElement* transaction = Field(node, DLMS_TRANSLATOR_TAGS_TRANSACTION_ID);
                const TranslatorElement* date = Field(node, DLMS_TRANSLATOR_TAGS_DATE_TIME);
                if (date == NULL) { date = Field(node, DLMS_TRANSLATOR_TAGS_TIME); }
                if (transaction == NULL) { return DLMS_ERROR_CODE_INVALID_PARAMETER; }
                TranslatorElement numeric = *transaction;
                numeric.name = "number";
                std::map<std::string, unsigned long> numbers;
                numbers["number"] = DATA_TYPE_OFFSET + DLMS_DATA_TYPE_UINT64;
                CGXByteBuffer encoded;
                int ret = EncodeTranslatorData(numeric, numbers, false, m_Hex, false, encoded);
                if (ret != 0) { return ret; }
                unsigned long first = 1;
                while (first < encoded.GetSize() && encoded.GetData()[first] == 0) { ++first; }
                data.SetUInt8((unsigned char)id);
                GXHelpers::SetObjectCount(encoded.GetSize() - first, data);
                data.Set(encoded.GetData() + first, encoded.GetSize() - first);
                if ((ret = Octets(Field(node, DLMS_TRANSLATOR_TAGS_ORIGINATOR_SYSTEM_TITLE), data)) != 0 ||
                    (ret = Octets(Field(node, DLMS_TRANSLATOR_TAGS_RECIPIENT_SYSTEM_TITLE), data)) != 0 ||
                    (ret = Octets(date, data)) != 0 ||
                    (ret = Octets(Field(node, DLMS_TRANSLATOR_TAGS_OTHER_INFORMATION), data)) != 0)
                {
                    return ret;
                }
                if (id == DLMS_COMMAND_GENERAL_CIPHERING)
                {
                    const TranslatorElement* info = Field(node, DLMS_TRANSLATOR_TAGS_KEY_INFO);
                    data.SetUInt8(info == NULL ? 0 : 1);
                    if (info != NULL)
                    {
                        const TranslatorElement* agreed = Field(*info, DLMS_TRANSLATOR_TAGS_AGREED_KEY);
                        const TranslatorElement* parameters = agreed == NULL ? NULL : Field(*agreed, DLMS_TRANSLATOR_TAGS_KEY_PARAMETERS);
                        if (parameters == NULL) { return DLMS_ERROR_CODE_INVALID_PARAMETER; }
                        data.SetUInt8(2);
                        data.SetUInt8(1);
                        if ((ret = Number(*parameters, 1, data)) != 0 ||
                            (ret = Octets(Field(*agreed, DLMS_TRANSLATOR_TAGS_KEY_CIPHERED_DATA), data)) != 0)
                        {
                            return ret;
                        }
                    }
                    return Octets(Field(node, DLMS_TRANSLATOR_TAGS_CIPHERED_CONTENT), data);
                }
                if ((ret = Octets(Field(node, DLMS_TRANSLATOR_TAGS_CONTENT), data)) != 0) { return ret; }
                return Octets(Field(node, DLMS_TRANSLATOR_TAGS_SIGNATURE), data);
            }
            case DLMS_COMMAND_CONFIRMED_SERVICE_ERROR:
            {
                bool standard = m_Type == DLMS_TRANSLATOR_OUTPUT_TYPE_STANDARD_XML;
                if ((!standard && (node.children.size() != 2 || node.children[1].children.size() != 1)) ||
                    (standard && (node.children.size() != 1 || node.children[0].children.size() != 1)))
                {
                    return DLMS_ERROR_CODE_INVALID_PARAMETER;
                }
                data.SetUInt8((unsigned char)id);
                int ret = standard ? data.SetUInt8(1) : Number(node.children[0], 1, data);
                const TranslatorElement& error = node.children[standard ? 0 : 1].children[0];
                DLMS_SERVICE_ERROR service = m_Type == DLMS_TRANSLATOR_OUTPUT_TYPE_SIMPLE_XML ?
                    CTranslatorSimpleTags::GetServiceError(error.name) : CTranslatorStandardTags::GetServiceError(error.name);
                if ((int)service < 0) { return DLMS_ERROR_CODE_INVALID_PARAMETER; }
                unsigned char value = m_Type == DLMS_TRANSLATOR_OUTPUT_TYPE_SIMPLE_XML ?
                    CTranslatorSimpleTags::GetError(service, TranslatorTrim(error.value)) :
                    CTranslatorStandardTags::GetError(service, TranslatorTrim(error.value));
                data.SetUInt8((unsigned char)service);
                data.SetUInt8(value);
                return ret;
            }
            case DLMS_COMMAND_EXCEPTION_RESPONSE:
            {
                if (node.children.size() < 2 || node.children.size() > 3) { return DLMS_ERROR_CODE_INVALID_PARAMETER; }
                std::string state = TranslatorTrim(node.children[0].value);
                std::string service = TranslatorTrim(node.children[1].value);
                DLMS_EXCEPTION_STATE_ERROR stateCode = m_Type == DLMS_TRANSLATOR_OUTPUT_TYPE_SIMPLE_XML ?
                    CTranslatorSimpleTags::ValueofStateError(state) : CTranslatorStandardTags::ValueofStateError(state);
                DLMS_EXCEPTION_SERVICE_ERROR serviceCode = m_Type == DLMS_TRANSLATOR_OUTPUT_TYPE_SIMPLE_XML ?
                    CTranslatorSimpleTags::ValueOfExceptionServiceError(service) : CTranslatorStandardTags::ValueOfExceptionServiceError(service);
                if ((int)stateCode < 1 || (int)serviceCode < 1) { return DLMS_ERROR_CODE_INVALID_PARAMETER; }
                data.SetUInt8((unsigned char)id);
                data.SetUInt8((unsigned char)stateCode);
                data.SetUInt8((unsigned char)serviceCode);
                if (node.children.size() == 3)
                {
                    if (serviceCode != DLMS_EXCEPTION_SERVICE_ERROR_INVOCATION_COUNTER_ERROR ||
                        Id(node.children[2]) != DLMS_TRANSLATOR_TAGS_INVOCATION_COUNTER)
                    {
                        return DLMS_ERROR_CODE_INVALID_PARAMETER;
                    }
                    return Number(node.children[2], 4, data);
                }
                return 0;
            }
            case DLMS_COMMAND_GENERAL_BLOCK_TRANSFER:
            case DLMS_COMMAND_GENERAL_GLO_CIPHERING:
            case DLMS_COMMAND_GENERAL_DED_CIPHERING:
            case DLMS_COMMAND_GATEWAY_REQUEST:
            case DLMS_COMMAND_GATEWAY_RESPONSE:
            case DLMS_COMMAND_ACCESS_REQUEST:
            case DLMS_COMMAND_ACCESS_RESPONSE:
            case DLMS_COMMAND_DATA_NOTIFICATION_CONFIRM:
                data.SetUInt8((unsigned char)id);
                return Children(node, data, id);
            case DLMS_COMMAND_INFORMATION_REPORT:
                data.SetUInt8((unsigned char)id);
                if (!Has(node, DLMS_TRANSLATOR_TAGS_DATE_TIME) && !Has(node, DLMS_TRANSLATOR_TAGS_TIME)) { data.SetUInt8(0); }
                return Children(node, data, id);
            case DLMS_COMMAND_EVENT_NOTIFICATION:
                data.SetUInt8((unsigned char)id);
                if (!Has(node, DLMS_TRANSLATOR_TAGS_INVOKE_ID)) { data.SetUInt8(0xC1); }
                return Children(node, data, id);
            case DLMS_TRANSLATOR_TAGS_BLOCK_CONTROL:
            case DLMS_TRANSLATOR_TAGS_NETWORK_ID:
                return Number(node, 1, data);
            case DLMS_TRANSLATOR_TAGS_BLOCK_NUMBER_ACK:
                return Number(node, 2, data);
            case DLMS_TRANSLATOR_TAGS_PHYSICAL_DEVICE_ADDRESS:
            case DLMS_TRANSLATOR_TAGS_SYSTEM_TITLE:
            case DLMS_TRANSLATOR_TAGS_CIPHERED_SERVICE:
            case DLMS_TRANSLATOR_TAGS_BLOCK_DATA:
            {
                std::string hex;
                for (size_t pos = 0; pos < node.value.size(); ++pos)
                {
                    if (!isspace((unsigned char)node.value[pos]))
                    {
                        if (!isxdigit((unsigned char)node.value[pos])) { return DLMS_ERROR_CODE_INVALID_PARAMETER; }
                        hex += node.value[pos];
                    }
                }
                if (hex.size() % 2 != 0) { return DLMS_ERROR_CODE_INVALID_PARAMETER; }
                CGXByteBuffer bytes;
                bytes.SetHexString(hex);
                GXHelpers::SetObjectCount(bytes.GetSize(), data);
                return data.Set(&bytes);
            }
            case DLMS_COMMAND_AARQ:
            case DLMS_COMMAND_AARE:
            {
                CGXByteBuffer fields;
                for (size_t pos = 0; pos < node.children.size(); ++pos)
                {
                    int ret = Association(node.children[pos], fields, id);
                    if (ret != 0) { return ret; }
                }
                return Ber((unsigned char)id, fields, data);
            }
            case DLMS_COMMAND_GLO_GET_REQUEST:
            case DLMS_COMMAND_GLO_GET_RESPONSE:
            case DLMS_COMMAND_GLO_SET_REQUEST:
            case DLMS_COMMAND_GLO_SET_RESPONSE:
            case DLMS_COMMAND_GLO_METHOD_REQUEST:
            case DLMS_COMMAND_GLO_METHOD_RESPONSE:
            case DLMS_COMMAND_GLO_INITIATE_REQUEST:
            case DLMS_COMMAND_GLO_INITIATE_RESPONSE:
            case DLMS_COMMAND_GLO_READ_REQUEST:
            case DLMS_COMMAND_GLO_READ_RESPONSE:
            case DLMS_COMMAND_GLO_WRITE_REQUEST:
            case DLMS_COMMAND_GLO_WRITE_RESPONSE:
            case DLMS_COMMAND_GLO_CONFIRMED_SERVICE_ERROR:
            case DLMS_COMMAND_GLO_EVENT_NOTIFICATION_REQUEST:
            case DLMS_COMMAND_DED_GET_REQUEST:
            case DLMS_COMMAND_DED_GET_RESPONSE:
            case DLMS_COMMAND_DED_SET_REQUEST:
            case DLMS_COMMAND_DED_SET_RESPONSE:
            case DLMS_COMMAND_DED_METHOD_REQUEST:
            case DLMS_COMMAND_DED_METHOD_RESPONSE:
            case DLMS_COMMAND_DED_INITIATE_REQUEST:
            case DLMS_COMMAND_DED_INITIATE_RESPONSE:
            case DLMS_COMMAND_DED_READ_REQUEST:
            case DLMS_COMMAND_DED_READ_RESPONSE:
            case DLMS_COMMAND_DED_WRITE_REQUEST:
            case DLMS_COMMAND_DED_WRITE_RESPONSE:
            case DLMS_COMMAND_DED_CONFIRMED_SERVICE_ERROR:
            case DLMS_COMMAND_DED_EVENT_NOTIFICATION:
            {
                std::string hex = TranslatorTrim(node.value);
                if (!node.children.empty() || hex.size() % 2 != 0) { return DLMS_ERROR_CODE_INVALID_PARAMETER; }
                for (size_t pos = 0; pos < hex.size(); ++pos)
                {
                    if (!isxdigit((unsigned char)hex[pos])) { return DLMS_ERROR_CODE_INVALID_PARAMETER; }
                }
                CGXByteBuffer bytes;
                bytes.SetHexString(hex);
                data.SetUInt8((unsigned char)id);
                GXHelpers::SetObjectCount(bytes.GetSize(), data);
                return data.Set(&bytes);
            }
            case DLMS_COMMAND_READ_REQUEST:
            case DLMS_COMMAND_READ_RESPONSE:
            case DLMS_COMMAND_WRITE_RESPONSE:
                data.SetUInt8((unsigned char)id);
                GXHelpers::SetObjectCount((unsigned long)node.children.size(), data);
                return Children(node, data, id);
            case DLMS_COMMAND_WRITE_REQUEST:
                data.SetUInt8((unsigned char)id);
                return Children(node, data, id);
            case (DLMS_COMMAND_READ_REQUEST << 8) | DLMS_VARIABLE_ACCESS_SPECIFICATION_VARIABLE_NAME:
            case (DLMS_COMMAND_WRITE_REQUEST << 8) | DLMS_VARIABLE_ACCESS_SPECIFICATION_VARIABLE_NAME:
                data.SetUInt8(DLMS_VARIABLE_ACCESS_SPECIFICATION_VARIABLE_NAME);
                return Number(node, 2, data, true);
            case DLMS_TRANSLATOR_TAGS_LIST_OF_VARIABLE_ACCESS_SPECIFICATION:
            case DLMS_TRANSLATOR_TAGS_LIST_OF_DATA:
            case DLMS_TRANSLATOR_TAGS_VALUE_LIST:
                GXHelpers::SetObjectCount((unsigned long)node.children.size(), data);
                return Children(node, data, command);
            case DLMS_TRANSLATOR_TAGS_VARIABLE_ACCESS_SPECIFICATION:
            case DLMS_TRANSLATOR_TAGS_CHOICE:
                return Children(node, data, command);
            case DLMS_TRANSLATOR_TAGS_SUCCESS:
                return data.SetUInt8(0);
            case DLMS_COMMAND_INITIATE_REQUEST:
            case DLMS_COMMAND_INITIATE_RESPONSE:
                data.SetUInt8((unsigned char)id);
                data.SetUInt8(0);
                if (id == DLMS_COMMAND_INITIATE_REQUEST)
                {
                    data.SetUInt8(0);
                    data.SetUInt8(0);
                }
                return Children(node, data, id);
            case TRANSLATOR_GENERAL_TAGS_RESPONSE_ALLOWED:
                return node.value == "true" ? 0 : DLMS_ERROR_CODE_INVALID_PARAMETER;
            case TRANSLATOR_GENERAL_TAGS_PROPOSED_DLMS_VERSION_NUMBER:
            case TRANSLATOR_GENERAL_TAGS_NEGOTIATED_DLMS_VERSION_NUMBER:
                return Number(node, 1, data);
            case TRANSLATOR_GENERAL_TAGS_PROPOSED_MAX_PDU_SIZE:
            case TRANSLATOR_GENERAL_TAGS_NEGOTIATED_MAX_PDU_SIZE:
            case TRANSLATOR_GENERAL_TAGS_VAA_NAME:
                return Number(node, 2, data);
            case TRANSLATOR_GENERAL_TAGS_PROPOSED_CONFORMANCE:
            case TRANSLATOR_GENERAL_TAGS_NEGOTIATED_CONFORMANCE:
            {
                unsigned long conformance = 0;
                std::vector<std::string> names;
                for (size_t pos = 0; pos < node.children.size(); ++pos)
                {
                    std::map<std::string, std::string>::const_iterator attr = node.children[pos].attributes.find("Name");
                    if (attr == node.children[pos].attributes.end()) { return DLMS_ERROR_CODE_INVALID_PARAMETER; }
                    names.push_back(attr->second);
                }
                std::istringstream text(node.value);
                std::string name;
                while (text >> name) { names.push_back(name); }
                for (size_t pos = 0; pos < names.size(); ++pos)
                {
                    DLMS_CONFORMANCE flag = names[pos] == "Set" ? DLMS_CONFORMANCE_SET :
                        CTranslatorSimpleTags::ValueOfConformance(names[pos]);
                    if ((int)flag == -1) { flag = CTranslatorStandardTags::ValueOfConformance(names[pos]); }
                    if ((int)flag == -1) { return DLMS_ERROR_CODE_INVALID_PARAMETER; }
                    conformance |= flag;
                }
                data.SetUInt8(0x5F);
                data.SetUInt8(0x1F);
                data.SetUInt8(4);
                data.SetUInt8(0);
                data.SetUInt8(GXHelpers::SwapBits((unsigned char)conformance));
                data.SetUInt8(GXHelpers::SwapBits((unsigned char)(conformance >> 8)));
                return data.SetUInt8(GXHelpers::SwapBits((unsigned char)(conformance >> 16)));
            }
            case DLMS_TRANSLATOR_TAGS_INVOKE_ID:
            case DLMS_TRANSLATOR_TAGS_ATTRIBUTE_ID:
            case DLMS_TRANSLATOR_TAGS_METHOD_ID:
            case DLMS_TRANSLATOR_TAGS_ACCESS_SELECTOR:
            case DLMS_TRANSLATOR_TAGS_SELECTOR:
            case DLMS_TRANSLATOR_TAGS_LAST_BLOCK: return Number(node, 1, data);
            case DLMS_TRANSLATOR_TAGS_CLASS_ID: return Number(node, 2, data);
            case DLMS_TRANSLATOR_TAGS_LONG_INVOKE_ID:
                return Number(node, 4, data);
            case DLMS_TRANSLATOR_TAGS_BLOCK_NUMBER:
                return Number(node, command == DLMS_COMMAND_GENERAL_BLOCK_TRANSFER ? 2 : 4, data);
            case DLMS_TRANSLATOR_TAGS_INSTANCE_ID:
            {
                TranslatorElement value = node;
                value.name = m_Type == DLMS_TRANSLATOR_OUTPUT_TYPE_SIMPLE_XML ? "OctetString" : "octet-string";
                CGXByteBuffer encoded;
                int ret = EncodeTranslatorData(value, m_Tags,
                    m_Type == DLMS_TRANSLATOR_OUTPUT_TYPE_SIMPLE_XML, m_Hex, false, encoded);
                if (ret != 0 || encoded.GetSize() != 8) { return DLMS_ERROR_CODE_INVALID_PARAMETER; }
                return data.Set(&encoded, 2, 6);
            }
            case DLMS_TRANSLATOR_TAGS_ATTRIBUTE_DESCRIPTOR:
            {
                int ret = Children(node, data, command);
                if (ret == 0 && command != DLMS_COMMAND_ACCESS_REQUEST && command != DLMS_COMMAND_ACCESS_RESPONSE &&
                    command != DLMS_COMMAND_EVENT_NOTIFICATION)
                {
                    ret = data.SetUInt8(0);
                }
                return ret;
            }
            case DLMS_TRANSLATOR_TAGS_ATTRIBUTE_DESCRIPTOR_LIST:
            case DLMS_TRANSLATOR_TAGS_LIST_OF_ACCESS_REQUEST_SPECIFICATION:
            case DLMS_TRANSLATOR_TAGS_LIST_OF_ACCESS_RESPONSE_SPECIFICATION:
            case DLMS_TRANSLATOR_TAGS_ACCESS_REQUEST_LIST_OF_DATA:
            case DLMS_TRANSLATOR_TAGS_ACCESS_RESPONSE_LIST_OF_DATA:
                GXHelpers::SetObjectCount((unsigned long)node.children.size(), data);
                return Children(node, data, command);
            case DLMS_TRANSLATOR_TAGS_METHOD_INVOCATION_PARAMETERS:
            case DLMS_TRANSLATOR_TAGS_RETURN_PARAMETERS:
                data.SetUInt8(1);
                if (id == DLMS_TRANSLATOR_TAGS_RETURN_PARAMETERS && !node.children.empty() &&
                    Id(node.children[0]) == DLMS_TRANSLATOR_TAGS_DATA)
                {
                    data.SetUInt8(0);
                }
                return Children(node, data, command);
            case DLMS_TRANSLATOR_TAGS_ACCESS_SELECTION:
                data.SetUInt8(1);
                return Children(node, data, command);
            case DLMS_TRANSLATOR_TAGS_RESULT:
                if (data.GetSize() >= 2 && ((command == DLMS_COMMAND_GET_RESPONSE && data.GetData()[1] == 3) ||
                    (command == DLMS_COMMAND_SET_RESPONSE && (data.GetData()[1] == 4 || data.GetData()[1] == 5))))
                {
                    GXHelpers::SetObjectCount((unsigned long)node.children.size(), data);
                }
                if (node.value.find_first_not_of(" \t\r\n") != std::string::npos)
                {
                    std::string value = node.value;
                    DLMS_ERROR_CODE error = CGXDLMSTranslator::ValueOfErrorCode(m_Type, value);
                    if ((int)error < 0) { return DLMS_ERROR_CODE_INVALID_PARAMETER; }
                    return data.SetUInt8((unsigned char)error);
                }
                return Children(node, data, command);
            case DLMS_TRANSLATOR_TAGS_DATA:
                if (command == DLMS_COMMAND_GET_RESPONSE || command == DLMS_COMMAND_READ_RESPONSE)
                {
                    data.SetUInt8(0);
                }
                return Children(node, data, command);
            case DLMS_TRANSLATOR_TAGS_DATA_ACCESS_ERROR:
            case DLMS_TRANSLATOR_TAGS_DATA_ACCESS_RESULT:
            {
                std::string value = node.value;
                DLMS_ERROR_CODE error = CGXDLMSTranslator::ValueOfErrorCode(m_Type, value);
                if ((int)error < 0) { return DLMS_ERROR_CODE_INVALID_PARAMETER; }
                if (command == DLMS_COMMAND_GET_RESPONSE || command == DLMS_COMMAND_READ_RESPONSE || command == DLMS_COMMAND_METHOD_RESPONSE)
                {
                    data.SetUInt8(1);
                }
                return data.SetUInt8((unsigned char)error);
            }
            case DLMS_TRANSLATOR_TAGS_VALUE:
            case DLMS_TRANSLATOR_TAGS_ATTRIBUTE_VALUE:
            case DLMS_TRANSLATOR_TAGS_DATA_BLOCK:
            case DLMS_TRANSLATOR_TAGS_PBLOCK:
            case DLMS_TRANSLATOR_TAGS_ACCESS_REQUEST_BODY:
            case DLMS_TRANSLATOR_TAGS_ACCESS_REQUEST_SPECIFICATION:
            case DLMS_TRANSLATOR_TAGS_ACCESS_RESPONSE_SPECIFICATION:
            case DLMS_TRANSLATOR_TAGS_ACCESS_PARAMETERS:
            case DLMS_TRANSLATOR_TAGS_SINGLE_RESPONSE:
            case DLMS_TRANSLATOR_TAGS_METHOD_DESCRIPTOR:
            case DLMS_TRANSLATOR_TAGS_ATTRIBUTE_DESCRIPTOR_WITH_SELECTION:
            case DLMS_TRANSLATOR_TAGS_NOTIFICATION_BODY:
            case DLMS_TRANSLATOR_TAGS_DATA_VALUE:
                return Children(node, data, command);
            case DLMS_TRANSLATOR_TAGS_ACCESS_RESPONSE_BODY:
                data.SetUInt8(Has(node, DLMS_TRANSLATOR_TAGS_LIST_OF_ACCESS_REQUEST_SPECIFICATION) ? 1 : 0);
                return Children(node, data, command);
            case DLMS_COMMAND_DATA_NOTIFICATION:
                data.SetUInt8((unsigned char)id);
                return Children(node, data, id);
            case DLMS_TRANSLATOR_TAGS_DATE_TIME:
            case DLMS_TRANSLATOR_TAGS_TIME:
            {
                CGXByteBuffer bytes;
                std::string value = node.value;
                if (value.size() % 2 != 0) { return DLMS_ERROR_CODE_INVALID_PARAMETER; }
                for (size_t pos = 0; pos < value.size(); ++pos)
                {
                    if (!isxdigit((unsigned char)value[pos])) { return DLMS_ERROR_CODE_INVALID_PARAMETER; }
                }
                bytes.SetHexString(value);
                GXHelpers::SetObjectCount(bytes.GetSize(), data);
                return data.Set(&bytes);
            }
            case DLMS_TRANSLATOR_TAGS_RAW_DATA:
            {
                CGXByteBuffer bytes;
                std::string value;
                for (size_t pos = 0; pos < node.value.size(); ++pos)
                {
                    if (!isspace((unsigned char)node.value[pos])) { value += node.value[pos]; }
                }
                if (value.size() % 2 != 0) { return DLMS_ERROR_CODE_INVALID_PARAMETER; }
                for (size_t pos = 0; pos < value.size(); ++pos)
                {
                    if (!isxdigit((unsigned char)value[pos])) { return DLMS_ERROR_CODE_INVALID_PARAMETER; }
                }
                bytes.SetHexString(value);
                if (command == 0) { return data.Set(bytes.GetData(), bytes.GetSize()); }
                if (command == DLMS_COMMAND_GET_RESPONSE) { data.SetUInt8(0); }
                GXHelpers::SetObjectCount(bytes.GetSize(), data);
                return data.Set(&bytes);
            }
            case DLMS_COMMAND_RELEASE_REQUEST:
            case DLMS_COMMAND_RELEASE_RESPONSE:
            {
                if (node.children.size() != 1 || Id(node.children[0]) != DLMS_TRANSLATOR_TAGS_REASON)
                {
                    return DLMS_ERROR_CODE_INVALID_PARAMETER;
                }
                std::string reason = node.children[0].value;
                unsigned char code;
                if (reason == "Normal" || reason == "normal") { code = 0; }
                else if (reason == "Urgent" || reason == "urgent" || reason == "NotFinished" || reason == "not-finished") { code = 1; }
                else if (reason == "UserDefined" || reason == "user-defined") { code = 30; }
                else { return DLMS_ERROR_CODE_INVALID_PARAMETER; }
                data.SetUInt8((unsigned char)id);
                data.SetUInt8(3);
                data.SetUInt8(0x80);
                data.SetUInt8(1);
                return data.SetUInt8(code);
            }
            default: return DLMS_ERROR_CODE_INVALID_PARAMETER;
            }
        }
    };
}

int CGXDLMSTranslator::XmlToPduPlain(const std::string& xml, CGXByteBuffer& pdu)
{
    TranslatorXmlReader reader(xml);
    TranslatorElement root;
    if (!reader.Element(root, 0) || !reader.Finished())
    {
        return DLMS_ERROR_CODE_INVALID_PARAMETER;
    }
    CGXByteBuffer encoded;
    unsigned char control = 0;
    const TranslatorElement* controlNode = TranslatorControl(root, control);
    if (controlNode != NULL)
    {
        unsigned long source = control == DLMS_COMMAND_UA ? 1 : 16;
        unsigned long target = control == DLMS_COMMAND_UA ? 16 : 1;
        std::map<std::string, unsigned long> numbers;
        numbers["number"] = DATA_TYPE_OFFSET + DLMS_DATA_TYPE_UINT32;
        for (size_t pos = 0; pos < root.children.size(); ++pos)
        {
            const TranslatorElement& item = root.children[pos];
            if (item.name == "SourceAddress" || item.name == "TargetAddress")
            {
                TranslatorElement number = item;
                number.name = "number";
                CGXByteBuffer bytes;
                int ret = EncodeTranslatorData(number, numbers, false, true, false, bytes);
                if (ret != 0) { return ret; }
                bytes.SetPosition(1);
                unsigned long address;
                if ((ret = bytes.GetUInt32(&address)) != 0) { return ret; }
                if (item.name == "SourceAddress") { source = address; }
                else { target = address; }
            }
        }
        CGXByteBuffer parameters;
        for (size_t pos = 0; pos < controlNode->children.size(); ++pos)
        {
            const TranslatorElement& item = controlNode->children[pos];
            unsigned char identifier = item.name == "MaxInfoTX" ? 5 : item.name == "MaxInfoRX" ? 6 :
                item.name == "WindowSizeTX" ? 7 : item.name == "WindowSizeRX" ? 8 : 0;
            if (identifier == 0) { return DLMS_ERROR_CODE_INVALID_PARAMETER; }
            TranslatorElement number = item;
            number.name = "number";
            CGXByteBuffer bytes;
            int ret = EncodeTranslatorData(number, numbers, false, false, false, bytes);
            if (ret != 0) { return ret; }
            unsigned long first = 1;
            if (identifier < 7)
            {
                if (bytes.GetData()[1] == 0 && bytes.GetData()[2] == 0)
                {
                    first = bytes.GetData()[3] == 0 ? 4 : 3;
                }
            }
            parameters.SetUInt8(identifier);
            parameters.SetUInt8((unsigned char)(5 - first));
            parameters.Set(bytes.GetData() + first, 5 - first);
        }
        CGXByteBuffer information;
        if (parameters.GetSize() != 0)
        {
            information.SetUInt8(0x81);
            information.SetUInt8(0x80);
            information.SetUInt8((unsigned char)parameters.GetSize());
            information.Set(parameters.GetData(), parameters.GetSize());
        }
        CGXDLMSSettings settings(control == DLMS_COMMAND_UA);
        settings.SetClientAddress(control == DLMS_COMMAND_UA ? target : source);
        settings.SetServerAddress(control == DLMS_COMMAND_UA ? source : target);
        int ret = CGXDLMS::GetHdlcFrame(settings, control, information.GetSize() == 0 ? NULL : &information, encoded);
        if (ret == 0)
        {
            pdu.Clear();
            ret = pdu.Set(encoded.GetData(), encoded.GetSize());
        }
        return ret;
    }
    std::string rootName = root.name;
    std::transform(rootName.begin(), rootName.end(), rootName.begin(), ::tolower);
    if (rootName == "hdlc" || rootName == "wrapper" || rootName == "sms" || rootName == "coap" || rootName == "plc" || rootName == "plcsfsk")
    {
        bool found = false;
        for (size_t pos = 0; pos < root.children.size(); ++pos)
        {
            if (root.children[pos].name == "PDU" && root.children[pos].children.size() == 1)
            {
                TranslatorElement application = root.children[pos].children[0];
                root = application;
                found = true;
                break;
            }
        }
        if (!found) { return DLMS_ERROR_CODE_INVALID_PARAMETER; }
    }
    std::map<std::string, unsigned long> tags = m_TagsByName;
    for (std::map<unsigned long, std::string>::iterator it = m_Tags.begin(); it != m_Tags.end(); ++it)
    {
        if (it->first >= 0xFF00 && it->first <= 0xFFFF)
        {
            std::string name = it->second;
            if (m_OutputType == DLMS_TRANSLATOR_OUTPUT_TYPE_SIMPLE_XML)
            {
                std::transform(name.begin(), name.end(), name.begin(), ::tolower);
            }
            tags[name] = it->first;
        }
    }
    if (m_OutputType == DLMS_TRANSLATOR_OUTPUT_TYPE_STANDARD_XML)
    {
        tags["initiateRequest"] = DLMS_COMMAND_INITIATE_REQUEST;
        tags["last-block"] = DLMS_TRANSLATOR_TAGS_LAST_BLOCK;
        tags["raw-data"] = DLMS_TRANSLATOR_TAGS_RAW_DATA;
        tags["Ok"] = DLMS_TRANSLATOR_TAGS_SUCCESS;
        tags["Data"] = DLMS_TRANSLATOR_TAGS_VALUE;
        tags["set-response-datablock"] = (DLMS_COMMAND_SET_RESPONSE << 8) | DLMS_SET_RESPONSE_TYPE_DATA_BLOCK;
        tags["action-request-next-pblock"] = (DLMS_COMMAND_METHOD_REQUEST << 8) | DLMS_ACTION_REQUEST_TYPE_NEXT_BLOCK;
        tags["action-request-with-block"] = (DLMS_COMMAND_METHOD_REQUEST << 8) | DLMS_ACTION_REQUEST_TYPE_WITH_BLOCK;
        tags["action-request-with-list-and-block"] = (DLMS_COMMAND_METHOD_REQUEST << 8) | DLMS_ACTION_REQUEST_TYPE_WITH_BLOCK;
        tags["InformationReport"] = DLMS_COMMAND_INFORMATION_REPORT;
    }
    else
    {
        tags["actionrequestwithblock"] = (DLMS_COMMAND_METHOD_REQUEST << 8) | DLMS_ACTION_REQUEST_TYPE_WITH_BLOCK;
    }
    TranslatorPduEncoder encoder(tags, m_OutputType, m_Hex, m_ShowStringAsHex);
    int ret = encoder.Encode(root, encoded, 0);
    if (ret == 0)
    {
        pdu.Clear();
        ret = pdu.Set(&encoded);
    }
    return ret;
}

int CGXDLMSTranslator::XmlToHexPdu(const std::string& xml, std::string& hex)
{
    CGXByteBuffer data;
    int ret = XmlToPdu(xml, data);
    if (ret == 0)
    {
        hex = data.ToHexString(false);
    }
    return ret;
}

namespace
{
    /** @brief Validated fields of a general-signing or general-ciphering envelope. */
    struct TranslatorGeneralPacket
    {
        unsigned char command, keyChoice, keyId, scheme;
        CGXByteBuffer transaction, originator, recipient, date, other, header, content, signature, keyData;
        TranslatorGeneralPacket() : command(0), keyChoice(255), keyId(0), scheme(0) {}
        /** @brief Read one bounded A-XDR octet string. */
        bool Field(CGXByteBuffer& packet, CGXByteBuffer& value, unsigned long minimum, unsigned long maximum)
        {
            unsigned long length;
            if (GXHelpers::GetObjectCount(packet, length) != 0 || length < minimum || length > maximum || length > packet.Available())
            {
                return false;
            }
            value.Set(packet.GetData() + packet.GetPosition(), length);
            packet.SetPosition(packet.GetPosition() + length);
            return true;
        }
        /** @brief Parse definite-length envelope fields without touching caller bytes. */
        bool Parse(CGXByteBuffer& input)
        {
            CGXByteBuffer packet;
            packet.Set(input.GetData() + input.GetPosition(), input.Available());
            if (packet.GetUInt8(&command) != 0 || (command != 0xDF && command != DLMS_COMMAND_GENERAL_CIPHERING) ||
                !Field(packet, transaction, 0, 8) || !Field(packet, originator, 8, 8) ||
                !Field(packet, recipient, 8, 8) || !Field(packet, date, 0, 12) ||
                (date.GetSize() != 0 && date.GetSize() != 12) || !Field(packet, other, 0, packet.Available()))
            {
                return false;
            }
            header.Set(packet.GetData() + 1, packet.GetPosition() - 1);
            if (command == DLMS_COMMAND_GENERAL_CIPHERING)
            {
                unsigned char present;
                if (packet.GetUInt8(&present) != 0 || present > 1) { return false; }
                if (present != 0)
                {
                    if (packet.GetUInt8(&keyChoice) != 0) { return false; }
                    if (keyChoice == 0)
                    {
                        if (packet.GetUInt8(&keyId) != 0 || keyId > 1) { return false; }
                    }
                    else if (keyChoice == 1)
                    {
                        if (packet.GetUInt8(&keyId) != 0 || keyId != 0 || !Field(packet, keyData, 24, 40)) { return false; }
                    }
                    else if (keyChoice == 2)
                    {
                        unsigned long length;
                        if (GXHelpers::GetObjectCount(packet, length) != 0 || length != 1 ||
                            packet.GetUInt8(&scheme) != 0 || (scheme != 1 && scheme != 2) || !Field(packet, keyData, 0, 192))
                        {
                            return false;
                        }
                        if (scheme == 2 && keyData.GetSize() != 0) { return false; }
                    }
                    else { return false; }
                }
            }
            if (!Field(packet, content, 1, packet.Available())) { return false; }
            if (command == 0xDF && (!Field(packet, signature, 64, 96) ||
                (signature.GetSize() != 64 && signature.GetSize() != 96)))
            {
                return false;
            }
            return packet.Available() == 0;
        }
    };

    /** @brief Decode application grammars without executing COSEM server operations. */
    class TranslatorApplicationDecoder
    {
        CGXDLMSSettings& m_Settings;
        CGXDLMSTranslatorStructure& m_Xml;
        CGXByteBuffer& m_Data;
        /** @brief Read and serialize a bounded unsigned protocol integer. */
        int Number(unsigned long tag, unsigned int width)
        {
            unsigned long number = 0;
            unsigned short shortValue = 0;
            unsigned char byteValue = 0;
            int ret;
            if (width == 1)
            {
                ret = m_Data.GetUInt8(&byteValue);
                number = byteValue;
            }
            else if (width == 2)
            {
                ret = m_Data.GetUInt16(&shortValue);
                number = shortValue;
            }
            else { ret = m_Data.GetUInt32(&number); }
            if (ret != 0) { return ret; }
            std::string text;
            m_Xml.IntegerToHex(number, width * 2, text);
            m_Xml.AppendLine(tag, "", text);
            return 0;
        }
        /** @brief Decode one complete typed A-XDR value into the current XML container. */
        int Data()
        {
            CGXDataInfo info;
            CGXDLMSVariant value;
            info.SetXml(&m_Xml);
            int ret = GXHelpers::GetData(&m_Settings, m_Data, info, value);
            return ret == 0 && !info.IsComplete() ? DLMS_ERROR_CODE_FALSE : ret;
        }
        /** @brief Read a length-prefixed datetime, preserving wildcard and deviation bytes. */
        int Date()
        {
            unsigned long length;
            int ret = GXHelpers::GetObjectCount(m_Data, length);
            if (ret != 0 || (length != 0 && length != 12) || length > m_Data.Available())
            {
                return ret == 0 ? DLMS_ERROR_CODE_INVALID_PARAMETER : ret;
            }
            std::string text = m_Data.ToHexString(m_Data.GetPosition(), length, false);
            m_Data.SetPosition(m_Data.GetPosition() + length);
            m_Xml.AppendLine(DLMS_TRANSLATOR_TAGS_DATE_TIME, "", text);
            return 0;
        }
        /** @brief Read a COSEM attribute or method descriptor without selection bytes. */
        int Descriptor(bool method)
        {
            unsigned long tag = method ? DLMS_TRANSLATOR_TAGS_METHOD_DESCRIPTOR : DLMS_TRANSLATOR_TAGS_ATTRIBUTE_DESCRIPTOR;
            m_Xml.AppendStartTag(tag);
            int ret = Number(DLMS_TRANSLATOR_TAGS_CLASS_ID, 2);
            if (ret != 0 || m_Data.Available() < 7) { return ret == 0 ? DLMS_ERROR_CODE_FALSE : ret; }
            std::string text = m_Data.ToHexString(m_Data.GetPosition(), 6, false);
            m_Data.SetPosition(m_Data.GetPosition() + 6);
            m_Xml.AppendLine(DLMS_TRANSLATOR_TAGS_INSTANCE_ID, "", text);
            ret = Number(method ? DLMS_TRANSLATOR_TAGS_METHOD_ID : DLMS_TRANSLATOR_TAGS_ATTRIBUTE_ID, 1);
            m_Xml.AppendEndTag(tag);
            return ret;
        }
        /** @brief Decode the optional selective-access descriptor following an attribute. */
        int Selection()
        {
            unsigned char present;
            int ret = m_Data.GetUInt8(&present);
            if (ret != 0 || present > 1) { return ret == 0 ? DLMS_ERROR_CODE_INVALID_PARAMETER : ret; }
            if (present != 0)
            {
                m_Xml.AppendStartTag(DLMS_TRANSLATOR_TAGS_ACCESS_SELECTION);
                if ((ret = Number(DLMS_TRANSLATOR_TAGS_ACCESS_SELECTOR, 1)) != 0) { return ret; }
                m_Xml.AppendStartTag(DLMS_TRANSLATOR_TAGS_ACCESS_PARAMETERS);
                if ((ret = Data()) != 0) { return ret; }
                m_Xml.AppendEndTag(DLMS_TRANSLATOR_TAGS_ACCESS_PARAMETERS);
                m_Xml.AppendEndTag(DLMS_TRANSLATOR_TAGS_ACCESS_SELECTION);
            }
            return 0;
        }
        /** @brief Decode a definite count and emit the corresponding XML list header. */
        int Count(unsigned long tag, unsigned long& count)
        {
            int ret = GXHelpers::GetObjectCount(m_Data, count);
            if (ret != 0 || count > m_Data.Available()) { return ret == 0 ? DLMS_ERROR_CODE_INVALID_PARAMETER : ret; }
            std::string text;
            m_Xml.IntegerToHex(count, 2, text);
            m_Xml.AppendStartTag(tag, "Qty", text);
            return 0;
        }
        /** @brief Decode access GET/SET/ACTION descriptors, including long-form counts. */
        int AccessDescriptors()
        {
            unsigned long count;
            int ret = Count(DLMS_TRANSLATOR_TAGS_LIST_OF_ACCESS_REQUEST_SPECIFICATION, count);
            if (ret != 0) { return ret; }
            for (unsigned long pos = 0; pos < count; ++pos)
            {
                unsigned char service;
                if ((ret = m_Data.GetUInt8(&service)) != 0 || service < 1 || service > 3)
                {
                    return ret == 0 ? DLMS_ERROR_CODE_INVALID_PARAMETER : ret;
                }
                m_Xml.AppendStartTag(DLMS_TRANSLATOR_TAGS_ACCESS_REQUEST_SPECIFICATION);
                m_Xml.AppendStartTag(DLMS_COMMAND_ACCESS_REQUEST, service);
                if ((ret = Descriptor(service == 3)) != 0) { return ret; }
                m_Xml.AppendEndTag((unsigned long)DLMS_COMMAND_ACCESS_REQUEST, (unsigned long)service);
                m_Xml.AppendEndTag(DLMS_TRANSLATOR_TAGS_ACCESS_REQUEST_SPECIFICATION);
            }
            m_Xml.AppendEndTag(DLMS_TRANSLATOR_TAGS_LIST_OF_ACCESS_REQUEST_SPECIFICATION);
            return 0;
        }
        /** @brief Decode access data values in order, preserving null placeholders. */
        int AccessData(bool response)
        {
            unsigned long tag = response ? DLMS_TRANSLATOR_TAGS_ACCESS_RESPONSE_LIST_OF_DATA : DLMS_TRANSLATOR_TAGS_ACCESS_REQUEST_LIST_OF_DATA;
            unsigned long count;
            int ret = Count(tag, count);
            if (ret != 0) { return ret; }
            for (unsigned long pos = 0; pos < count; ++pos)
            {
                if ((ret = Data()) != 0) { return ret; }
            }
            m_Xml.AppendEndTag(tag);
            return 0;
        }
        /** @brief Decode an ACTION parameter block, including an opaque length-delimited payload. */
        int Block(unsigned long tag)
        {
            if (m_Data.Available() == 0 || m_Data.GetData()[m_Data.GetPosition()] > 1) { return DLMS_ERROR_CODE_INVALID_PARAMETER; }
            m_Xml.AppendStartTag(tag);
            int ret = Number(DLMS_TRANSLATOR_TAGS_LAST_BLOCK, 1);
            if (ret == 0) { ret = Number(DLMS_TRANSLATOR_TAGS_BLOCK_NUMBER, 4); }
            unsigned long length;
            if (ret != 0 || (ret = GXHelpers::GetObjectCount(m_Data, length)) != 0 || length > m_Data.Available())
            {
                return ret == 0 ? DLMS_ERROR_CODE_FALSE : ret;
            }
            std::string text = m_Data.ToHexString(m_Data.GetPosition(), length, false);
            m_Data.SetPosition(m_Data.GetPosition() + length);
            m_Xml.AppendLine(DLMS_TRANSLATOR_TAGS_RAW_DATA, "", text);
            m_Xml.AppendEndTag(tag);
            return 0;
        }
    public:
        /** @brief Borrow decoder state for the duration of a synchronous conversion. */
        TranslatorApplicationDecoder(CGXDLMSSettings& settings, CGXDLMSTranslatorStructure& xml, CGXByteBuffer& data) :
            m_Settings(settings), m_Xml(xml), m_Data(data) {}
        /** @brief Decode the application bytes after the command tag. */
        int Decode(unsigned char command)
        {
            m_Xml.AppendStartTag(command);
            int ret = 0;
            if (command == DLMS_COMMAND_SET_REQUEST)
            {
                unsigned char subtype;
                if ((ret = m_Data.GetUInt8(&subtype)) != 0 || subtype < 1 || subtype > 4) { return ret == 0 ? DLMS_ERROR_CODE_INVALID_PARAMETER : ret; }
                m_Xml.AppendStartTag(command, subtype);
                if ((ret = Number(DLMS_TRANSLATOR_TAGS_INVOKE_ID, 1)) != 0) { return ret; }
                if (subtype == 1 || subtype == 2)
                {
                    if ((ret = Descriptor(false)) != 0 || (ret = Selection()) != 0) { return ret; }
                }
                if (subtype == 1)
                {
                    m_Xml.AppendStartTag(DLMS_TRANSLATOR_TAGS_VALUE);
                    if ((ret = Data()) != 0) { return ret; }
                    m_Xml.AppendEndTag(DLMS_TRANSLATOR_TAGS_VALUE);
                }
                else if (subtype == 2 || subtype == 3)
                {
                    if ((ret = Block(DLMS_TRANSLATOR_TAGS_DATA_BLOCK)) != 0) { return ret; }
                }
                else
                {
                    unsigned long descriptors, values;
                    if ((ret = Count(DLMS_TRANSLATOR_TAGS_ATTRIBUTE_DESCRIPTOR_LIST, descriptors)) != 0) { return ret; }
                    for (unsigned long pos = 0; pos < descriptors; ++pos)
                    {
                        m_Xml.AppendStartTag(DLMS_TRANSLATOR_TAGS_ATTRIBUTE_DESCRIPTOR_WITH_SELECTION);
                        if ((ret = Descriptor(false)) != 0 || (ret = Selection()) != 0) { return ret; }
                        m_Xml.AppendEndTag(DLMS_TRANSLATOR_TAGS_ATTRIBUTE_DESCRIPTOR_WITH_SELECTION);
                    }
                    m_Xml.AppendEndTag(DLMS_TRANSLATOR_TAGS_ATTRIBUTE_DESCRIPTOR_LIST);
                    if ((ret = Count(DLMS_TRANSLATOR_TAGS_VALUE_LIST, values)) != 0 || descriptors != values)
                    {
                        return ret == 0 ? DLMS_ERROR_CODE_INVALID_PARAMETER : ret;
                    }
                    for (unsigned long pos = 0; pos < values; ++pos)
                    {
                        if ((ret = Data()) != 0) { return ret; }
                    }
                    m_Xml.AppendEndTag(DLMS_TRANSLATOR_TAGS_VALUE_LIST);
                }
                m_Xml.AppendEndTag((unsigned long)command, (unsigned long)subtype);
            }
            else if (command == DLMS_COMMAND_SET_RESPONSE)
            {
                unsigned char subtype;
                if ((ret = m_Data.GetUInt8(&subtype)) != 0 || subtype < 1 || subtype > 5) { return ret == 0 ? DLMS_ERROR_CODE_INVALID_PARAMETER : ret; }
                m_Xml.AppendStartTag(command, subtype);
                if ((ret = Number(DLMS_TRANSLATOR_TAGS_INVOKE_ID, 1)) != 0) { return ret; }
                if (subtype == 1 || subtype == 3)
                {
                    unsigned char status;
                    std::string text;
                    if ((ret = m_Data.GetUInt8(&status)) != 0 ||
                        (ret = CGXDLMSTranslator::ErrorCodeToString(m_Xml.GetOutputType(), (DLMS_ERROR_CODE)status, text)) != 0) { return ret; }
                    m_Xml.AppendLine(DLMS_TRANSLATOR_TAGS_RESULT, "", text);
                }
                if (subtype == 4 || subtype == 5)
                {
                    unsigned long count;
                    if ((ret = Count(DLMS_TRANSLATOR_TAGS_RESULT, count)) != 0) { return ret; }
                    for (unsigned long pos = 0; pos < count; ++pos)
                    {
                        unsigned char status;
                        std::string text;
                        if ((ret = m_Data.GetUInt8(&status)) != 0 ||
                            (ret = CGXDLMSTranslator::ErrorCodeToString(m_Xml.GetOutputType(), (DLMS_ERROR_CODE)status, text)) != 0) { return ret; }
                        m_Xml.AppendLine(DLMS_TRANSLATOR_TAGS_DATA_ACCESS_RESULT, "", text);
                    }
                    m_Xml.AppendEndTag(DLMS_TRANSLATOR_TAGS_RESULT);
                }
                if (subtype == 2 || subtype == 3 || subtype == 4)
                {
                    if ((ret = Number(DLMS_TRANSLATOR_TAGS_BLOCK_NUMBER, 4)) != 0) { return ret; }
                }
                m_Xml.AppendEndTag((unsigned long)command, (unsigned long)subtype);
            }
            else if (command == DLMS_COMMAND_METHOD_RESPONSE)
            {
                unsigned char subtype;
                if ((ret = m_Data.GetUInt8(&subtype)) != 0) { return ret; }
                m_Xml.AppendStartTag(command, subtype);
                if ((ret = Number(DLMS_TRANSLATOR_TAGS_INVOKE_ID, 1)) != 0) { return ret; }
                if (subtype == 1)
                {
                    bool standard = m_Xml.GetOutputType() == DLMS_TRANSLATOR_OUTPUT_TYPE_STANDARD_XML;
                    if (standard) { m_Xml.AppendStartTag(DLMS_TRANSLATOR_TAGS_SINGLE_RESPONSE); }
                    unsigned char status, present;
                    std::string text;
                    if ((ret = m_Data.GetUInt8(&status)) != 0 ||
                        (ret = CGXDLMSTranslator::ErrorCodeToString(m_Xml.GetOutputType(), (DLMS_ERROR_CODE)status, text)) != 0) { return ret; }
                    m_Xml.AppendLine(DLMS_TRANSLATOR_TAGS_RESULT, "", text);
                    if ((ret = m_Data.GetUInt8(&present)) != 0 || present > 1) { return ret == 0 ? DLMS_ERROR_CODE_INVALID_PARAMETER : ret; }
                    if (present != 0)
                    {
                        unsigned char choice;
                        if ((ret = m_Data.GetUInt8(&choice)) != 0) { return ret; }
                        m_Xml.AppendStartTag(DLMS_TRANSLATOR_TAGS_RETURN_PARAMETERS);
                        if (choice == 0)
                        {
                            m_Xml.AppendStartTag(DLMS_TRANSLATOR_TAGS_DATA);
                            if ((ret = Data()) != 0) { return ret; }
                            m_Xml.AppendEndTag(DLMS_TRANSLATOR_TAGS_DATA);
                        }
                        else if (choice == 1)
                        {
                            if ((ret = m_Data.GetUInt8(&status)) != 0 ||
                                (ret = CGXDLMSTranslator::ErrorCodeToString(m_Xml.GetOutputType(), (DLMS_ERROR_CODE)status, text)) != 0) { return ret; }
                            m_Xml.AppendLine(m_Xml.GetOutputType() == DLMS_TRANSLATOR_OUTPUT_TYPE_SIMPLE_XML ?
                                DLMS_TRANSLATOR_TAGS_DATA_ACCESS_ERROR : DLMS_TRANSLATOR_TAGS_DATA_ACCESS_RESULT, "", text);
                        }
                        else { return DLMS_ERROR_CODE_INVALID_PARAMETER; }
                        m_Xml.AppendEndTag(DLMS_TRANSLATOR_TAGS_RETURN_PARAMETERS);
                    }
                    if (standard) { m_Xml.AppendEndTag(DLMS_TRANSLATOR_TAGS_SINGLE_RESPONSE); }
                }
                else if (subtype == 2) { ret = Block(DLMS_TRANSLATOR_TAGS_PBLOCK); }
                else if (subtype == 4) { ret = Number(DLMS_TRANSLATOR_TAGS_BLOCK_NUMBER, 4); }
                else { return DLMS_ERROR_CODE_INVALID_PARAMETER; }
                if (ret != 0) { return ret; }
                m_Xml.AppendEndTag((unsigned long)command, (unsigned long)subtype);
            }
            else if (command == DLMS_COMMAND_GET_RESPONSE)
            {
                unsigned char subtype;
                if ((ret = m_Data.GetUInt8(&subtype)) != 0 || subtype != 2) { return ret == 0 ? DLMS_ERROR_CODE_INVALID_PARAMETER : ret; }
                m_Xml.AppendStartTag(command, subtype);
                if ((ret = Number(DLMS_TRANSLATOR_TAGS_INVOKE_ID, 1)) != 0) { return ret; }
                m_Xml.AppendStartTag(DLMS_TRANSLATOR_TAGS_RESULT);
                if ((ret = Number(DLMS_TRANSLATOR_TAGS_LAST_BLOCK, 1)) != 0 || (ret = Number(DLMS_TRANSLATOR_TAGS_BLOCK_NUMBER, 4)) != 0) { return ret; }
                m_Xml.AppendStartTag(DLMS_TRANSLATOR_TAGS_RESULT);
                unsigned char choice;
                if ((ret = m_Data.GetUInt8(&choice)) != 0) { return ret; }
                std::string text;
                if (choice == 0)
                {
                    unsigned long length;
                    if ((ret = GXHelpers::GetObjectCount(m_Data, length)) != 0 || length > m_Data.Available()) { return ret == 0 ? DLMS_ERROR_CODE_FALSE : ret; }
                    text = m_Data.ToHexString(m_Data.GetPosition(), length, false);
                    m_Data.SetPosition(m_Data.GetPosition() + length);
                    m_Xml.AppendLine(DLMS_TRANSLATOR_TAGS_RAW_DATA, "", text);
                }
                else if (choice == 1)
                {
                    unsigned char status;
                    if ((ret = m_Data.GetUInt8(&status)) != 0 ||
                        (ret = CGXDLMSTranslator::ErrorCodeToString(m_Xml.GetOutputType(), (DLMS_ERROR_CODE)status, text)) != 0) { return ret; }
                    m_Xml.AppendLine(m_Xml.GetOutputType() == DLMS_TRANSLATOR_OUTPUT_TYPE_SIMPLE_XML ?
                        DLMS_TRANSLATOR_TAGS_DATA_ACCESS_ERROR : DLMS_TRANSLATOR_TAGS_DATA_ACCESS_RESULT, "", text);
                }
                else { return DLMS_ERROR_CODE_INVALID_PARAMETER; }
                m_Xml.AppendEndTag(DLMS_TRANSLATOR_TAGS_RESULT);
                m_Xml.AppendEndTag(DLMS_TRANSLATOR_TAGS_RESULT);
                m_Xml.AppendEndTag((unsigned long)command, (unsigned long)subtype);
            }
            else if (command == DLMS_COMMAND_METHOD_REQUEST)
            {
                unsigned char subtype;
                if ((ret = m_Data.GetUInt8(&subtype)) != 0) { return ret; }
                m_Xml.AppendStartTag(command, subtype);
                if ((ret = Number(DLMS_TRANSLATOR_TAGS_INVOKE_ID, 1)) != 0) { return ret; }
                if (subtype == 1 || subtype == 4)
                {
                    if ((ret = Descriptor(true)) != 0) { return ret; }
                }
                if (subtype == 1)
                {
                    unsigned char present;
                    if ((ret = m_Data.GetUInt8(&present)) != 0 || present > 1) { return ret == 0 ? DLMS_ERROR_CODE_INVALID_PARAMETER : ret; }
                    if (present != 0)
                    {
                        m_Xml.AppendStartTag(DLMS_TRANSLATOR_TAGS_METHOD_INVOCATION_PARAMETERS);
                        if ((ret = Data()) != 0) { return ret; }
                        m_Xml.AppendEndTag(DLMS_TRANSLATOR_TAGS_METHOD_INVOCATION_PARAMETERS);
                    }
                }
                else if (subtype == 2) { ret = Number(DLMS_TRANSLATOR_TAGS_BLOCK_NUMBER, 4); }
                else if (subtype == 4 || subtype == 6) { ret = Block(DLMS_TRANSLATOR_TAGS_DATA_BLOCK); }
                else { return DLMS_ERROR_CODE_INVALID_PARAMETER; }
                if (ret != 0) { return ret; }
                m_Xml.AppendEndTag((unsigned long)command, (unsigned long)subtype);
            }
            else if (command == DLMS_COMMAND_EVENT_NOTIFICATION)
            {
                if ((ret = Number(DLMS_TRANSLATOR_TAGS_INVOKE_ID, 1)) != 0 || (ret = Date()) != 0 || (ret = Descriptor(false)) != 0) { return ret; }
                m_Xml.AppendStartTag(DLMS_TRANSLATOR_TAGS_ATTRIBUTE_VALUE);
                if ((ret = Data()) != 0) { return ret; }
                m_Xml.AppendEndTag(DLMS_TRANSLATOR_TAGS_ATTRIBUTE_VALUE);
            }
            else
            {
                if ((ret = Number(DLMS_TRANSLATOR_TAGS_LONG_INVOKE_ID, 4)) != 0 || (ret = Date()) != 0) { return ret; }
                if (command != DLMS_COMMAND_DATA_NOTIFICATION_CONFIRM)
                {
                    bool response = command == DLMS_COMMAND_ACCESS_RESPONSE;
                    unsigned long body = response ? DLMS_TRANSLATOR_TAGS_ACCESS_RESPONSE_BODY : DLMS_TRANSLATOR_TAGS_ACCESS_REQUEST_BODY;
                    m_Xml.AppendStartTag(body);
                    unsigned char present = 1;
                    if (response && ((ret = m_Data.GetUInt8(&present)) != 0 || present > 1)) { return ret == 0 ? DLMS_ERROR_CODE_INVALID_PARAMETER : ret; }
                    if (present != 0 && (ret = AccessDescriptors()) != 0) { return ret; }
                    if ((ret = AccessData(response)) != 0) { return ret; }
                    if (response)
                    {
                        unsigned long count;
                        if ((ret = Count(DLMS_TRANSLATOR_TAGS_LIST_OF_ACCESS_RESPONSE_SPECIFICATION, count)) != 0) { return ret; }
                        for (unsigned long pos = 0; pos < count; ++pos)
                        {
                            unsigned char service, status;
                            if ((ret = m_Data.GetUInt8(&service)) != 0 || (ret = m_Data.GetUInt8(&status)) != 0 || service < 1 || service > 3)
                            {
                                return ret == 0 ? DLMS_ERROR_CODE_INVALID_PARAMETER : ret;
                            }
                            std::string text;
                            if ((ret = CGXDLMSTranslator::ErrorCodeToString(m_Xml.GetOutputType(), (DLMS_ERROR_CODE)status, text)) != 0) { return ret; }
                            m_Xml.AppendStartTag(DLMS_TRANSLATOR_TAGS_ACCESS_RESPONSE_SPECIFICATION);
                            m_Xml.AppendStartTag(DLMS_COMMAND_ACCESS_RESPONSE, service);
                            m_Xml.AppendLine(DLMS_TRANSLATOR_TAGS_RESULT, "", text);
                            m_Xml.AppendEndTag((unsigned long)DLMS_COMMAND_ACCESS_RESPONSE, (unsigned long)service);
                            m_Xml.AppendEndTag(DLMS_TRANSLATOR_TAGS_ACCESS_RESPONSE_SPECIFICATION);
                        }
                        m_Xml.AppendEndTag(DLMS_TRANSLATOR_TAGS_LIST_OF_ACCESS_RESPONSE_SPECIFICATION);
                    }
                    m_Xml.AppendEndTag(body);
                }
            }
            m_Xml.AppendEndTag(command);
            return ret == 0 && m_Data.Available() != 0 ? DLMS_ERROR_CODE_INVALID_PARAMETER : ret;
        }
    };

    /** @brief Resolve per-call symmetric keys without retaining them in the translator. */
    int TranslatorKeys(CGXDLMSTranslatorContext& context, CGXCryptoKeyParameter& args)
    {
        args.SetKeyType((DLMS_CRYPTO_KEY_TYPE)(DLMS_CRYPTO_KEY_TYPE_BLOCK_CIPHER | DLMS_CRYPTO_KEY_TYPE_AUTHENTICATION));
        args.SetBlockCipherKey(context.Cipher.GetBlockCipherKey());
        args.SetAuthenticationKey(context.Cipher.GetAuthenticationKey());
        if (context.OnKeys != NULL)
        {
            int ret = context.OnKeys(context.State, args);
            if (ret != 0) { return ret; }
        }
        return 0;
    }

    /** @brief Resolve trusted ECC keys from configured pairs, certificates and per-call callbacks. */
    int TranslatorEccKeys(CGXDLMSTranslatorContext& context, DLMS_CERTIFICATE_TYPE type,
        CGXByteBuffer& originator, CGXByteBuffer& recipient, CGXPublicKey& peer, CGXPrivateKey& local)
    {
        unsigned int usage = type == DLMS_CERTIFICATE_TYPE_DIGITAL_SIGNATURE ?
            DLMS_KEY_USAGE_DIGITAL_SIGNATURE : DLMS_KEY_USAGE_KEY_AGREEMENT;
        std::vector<CGXx509Certificate>& certificates = context.Cipher.GetCertificates();
        for (size_t pos = 0; peer.GetRawValue().GetSize() == 0 && pos < certificates.size(); ++pos)
        {
            CGXByteBuffer title;
            if ((certificates[pos].GetKeyUsage() & usage) != 0 && certificates[pos].GetSystemTitle(title) == 0 &&
                title.GetSize() == 8 && memcmp(title.GetData(), originator.GetData(), 8) == 0)
            {
                peer = certificates[pos].GetPublicKey();
            }
        }
        for (size_t pos = 0; pos < context.Keys.size(); ++pos)
        {
            CGXx509Certificate& certificate = context.Keys[pos].second;
            CGXByteBuffer title;
            if ((certificate.GetKeyUsage() & usage) == 0 || certificate.GetSystemTitle(title) != 0 || title.GetSize() != 8)
            {
                continue;
            }
            if (peer.GetRawValue().GetSize() == 0 && memcmp(title.GetData(), originator.GetData(), 8) == 0)
            {
                peer = certificate.GetPublicKey();
            }
            if (local.GetRawValue().GetSize() == 0 && memcmp(title.GetData(), recipient.GetData(), 8) == 0)
            {
                local = context.Keys[pos].first.GetPrivateKey();
            }
        }
        if (context.OnKeys != NULL)
        {
            CGXCryptoKeyParameter args;
            args.SetKeyType(DLMS_CRYPTO_KEY_TYPE_ECDSA);
            args.SetCertificateType(type);
            args.SetSystemTitle(originator);
            args.SetRecipientSystemTitle(recipient);
            args.SetSecuritySuite(context.Cipher.GetSecuritySuite());
            args.SetPublicKey(peer);
            args.SetPrivateKey(local);
            int ret = context.OnKeys(context.State, args);
            if (ret != 0) { return ret; }
            peer = args.GetPublicKey();
            local = args.GetPrivateKey();
        }
        ECC scheme = context.Cipher.GetSecuritySuite() == DLMS_SECURITY_SUITE_V2 ? ECC_P384 : ECC_P256;
        if (peer.GetRawValue().GetSize() != 0 && peer.GetScheme() != scheme) { return DLMS_ERROR_CODE_INVALID_PARAMETER; }
        if (local.GetRawValue().GetSize() != 0 && local.GetScheme() != scheme) { return DLMS_ERROR_CODE_INVALID_PARAMETER; }
        return 0;
    }

    /** @brief Return the protected command matching an ordinary application PDU. */
    unsigned char TranslatorCipherCommand(unsigned char command, bool dedicated)
    {
        switch (command)
        {
        case DLMS_COMMAND_GET_REQUEST: return dedicated ? DLMS_COMMAND_DED_GET_REQUEST : DLMS_COMMAND_GLO_GET_REQUEST;
        case DLMS_COMMAND_GET_RESPONSE: return dedicated ? DLMS_COMMAND_DED_GET_RESPONSE : DLMS_COMMAND_GLO_GET_RESPONSE;
        case DLMS_COMMAND_SET_REQUEST: return dedicated ? DLMS_COMMAND_DED_SET_REQUEST : DLMS_COMMAND_GLO_SET_REQUEST;
        case DLMS_COMMAND_SET_RESPONSE: return dedicated ? DLMS_COMMAND_DED_SET_RESPONSE : DLMS_COMMAND_GLO_SET_RESPONSE;
        case DLMS_COMMAND_METHOD_REQUEST: return dedicated ? DLMS_COMMAND_DED_METHOD_REQUEST : DLMS_COMMAND_GLO_METHOD_REQUEST;
        case DLMS_COMMAND_METHOD_RESPONSE: return dedicated ? DLMS_COMMAND_DED_METHOD_RESPONSE : DLMS_COMMAND_GLO_METHOD_RESPONSE;
        case DLMS_COMMAND_INITIATE_REQUEST: return dedicated ? DLMS_COMMAND_DED_INITIATE_REQUEST : DLMS_COMMAND_GLO_INITIATE_REQUEST;
        case DLMS_COMMAND_INITIATE_RESPONSE: return dedicated ? DLMS_COMMAND_DED_INITIATE_RESPONSE : DLMS_COMMAND_GLO_INITIATE_RESPONSE;
        case DLMS_COMMAND_READ_REQUEST: return dedicated ? DLMS_COMMAND_DED_READ_REQUEST : DLMS_COMMAND_GLO_READ_REQUEST;
        case DLMS_COMMAND_READ_RESPONSE: return dedicated ? DLMS_COMMAND_DED_READ_RESPONSE : DLMS_COMMAND_GLO_READ_RESPONSE;
        case DLMS_COMMAND_WRITE_REQUEST: return dedicated ? DLMS_COMMAND_DED_WRITE_REQUEST : DLMS_COMMAND_GLO_WRITE_REQUEST;
        case DLMS_COMMAND_WRITE_RESPONSE: return dedicated ? DLMS_COMMAND_DED_WRITE_RESPONSE : DLMS_COMMAND_GLO_WRITE_RESPONSE;
        default: return 0;
        }
    }
}

int CGXDLMSTranslator::XmlToPdu(const std::string& xml, CGXByteBuffer& pdu)
{
    CGXByteBuffer encoded;
    int ret = XmlToPduPlain(xml, encoded);
    if (ret != 0) { return ret; }
    if (m_Security != DLMS_SECURITY_NONE && encoded.GetSize() != 0 && TranslatorCipherCommand(encoded.GetData()[0], false) != 0)
    {
        CGXCipher cipher(m_SystemTitle);
        cipher.SetSecurity(m_Security);
        cipher.SetSecuritySuite(m_BlockCipherKey.GetSize() == 32 ? DLMS_SECURITY_SUITE_V2 : DLMS_SECURITY_SUITE_V0);
        if ((ret = cipher.SetBlockCipherKey(m_BlockCipherKey)) != 0 || (ret = cipher.SetAuthenticationKey(m_AuthenticationKey)) != 0)
        {
            return ret;
        }
        cipher.SetDedicatedKey(m_DedicatedKey);
        cipher.SetFrameCounter(m_FrameCounter);
        CGXDLMSTranslatorContext context(cipher);
        ret = EncryptPdu(encoded, context, pdu);
        if (ret == 0) { m_FrameCounter = cipher.GetFrameCounter(); }
        return ret;
    }
    pdu.Clear();
    return pdu.Set(encoded.GetData(), encoded.GetSize());
}

int CGXDLMSTranslator::XmlToPdu(const std::string& xml, CGXDLMSTranslatorContext& context, CGXByteBuffer& pdu)
{
    CGXByteBuffer encoded;
    int ret = XmlToPduPlain(xml, encoded);
    if (ret != 0) { return ret; }
    if (context.Cipher.GetSecurity() != DLMS_SECURITY_NONE && encoded.GetSize() != 0 &&
        TranslatorCipherCommand(encoded.GetData()[0], false) != 0)
    {
        return EncryptPdu(encoded, context, pdu);
    }
    pdu.Clear();
    return pdu.Set(encoded.GetData(), encoded.GetSize());
}

int CGXDLMSTranslator::EncryptPdu(CGXByteBuffer& plain, CGXDLMSTranslatorContext& context, CGXByteBuffer& encrypted)
{
    if (plain.Available() == 0 || context.Cipher.GetSecurity() == DLMS_SECURITY_NONE ||
        context.Cipher.GetFrameCounter() >= 0xFFFFFFFFUL)
    {
        return DLMS_ERROR_CODE_INVALID_PARAMETER;
    }
    bool dedicated = context.Cipher.GetDedicatedKey().GetSize() != 0;
    unsigned char command = context.UseGeneralProtection ?
        (unsigned char)(dedicated ? DLMS_COMMAND_GENERAL_DED_CIPHERING : DLMS_COMMAND_GENERAL_GLO_CIPHERING) :
        TranslatorCipherCommand(plain.GetData()[plain.GetPosition()], dedicated);
    if (command == 0) { return DLMS_ERROR_CODE_INVALID_PARAMETER; }
    CGXCryptoKeyParameter args;
    args.SetCommand(command);
    args.SetOperation(DLMS_EHS_OPERATION_GMAC_ENCRYPT);
    args.SetSecuritySuite(context.Cipher.GetSecuritySuite());
    args.SetSecurity(context.Cipher.GetSecurity());
    args.SetSystemTitle(context.Cipher.GetSystemTitle());
    args.SetInvocationCounter(context.Cipher.GetFrameCounter());
    args.GetPlainText().Set(plain.GetData() + plain.GetPosition(), plain.Available());
    int ret = TranslatorKeys(context, args);
    if (ret != 0) { return ret; }
    CGXByteBuffer result;
    if (context.OnCrypto != NULL)
    {
        ret = context.OnCrypto(context.State, args);
        if (ret == 0)
        {
            result.Set(&args.GetEncrypted());
            context.Cipher.SetFrameCounter(context.Cipher.GetFrameCounter() + 1);
        }
    }
    else
    {
        CGXCipher cipher(context.Cipher.GetSystemTitle());
        cipher.SetSecuritySuite(args.GetSecuritySuite());
        cipher.SetFrameCounter(args.GetInvocationCounter());
        cipher.SetAuthenticationKey(args.GetAuthenticationKey());
        result.Set(&args.GetPlainText());
        CGXByteBuffer& key = dedicated ? context.Cipher.GetDedicatedKey() : args.GetBlockCipherKey();
        ret = cipher.Encrypt(args.GetSecuritySuite(), args.GetSecurity(), DLMS_COUNT_TYPE_PACKET,
            args.GetInvocationCounter(), command, context.Cipher.GetSystemTitle(), key, result, true);
        if (ret == 0) { context.Cipher.SetFrameCounter(cipher.GetFrameCounter()); }
    }
    if (ret == 0)
    {
        encrypted.Clear();
        ret = encrypted.Set(&result);
    }
    return ret;
}

int CGXDLMSTranslator::DecryptPdu(CGXByteBuffer& value, CGXDLMSTranslatorContext& context, CGXByteBuffer& plain)
{
    if (value.Available() != 0 && (value.GetData()[value.GetPosition()] == 0xDF ||
        value.GetData()[value.GetPosition()] == DLMS_COMMAND_GENERAL_CIPHERING))
    {
        return DecryptGeneralPdu(value, context, plain);
    }
    CGXByteBuffer packet;
    packet.Set(value.GetData() + value.GetPosition(), value.Available());
    unsigned char command, control;
    unsigned long length, counter;
    int ret = packet.GetUInt8(&command);
    if (ret != 0) { return ret; }
    CGXByteBuffer title;
    CGXByteBuffer& sourceTitle = context.ServerSystemTitle.GetSize() == 0 ? context.Cipher.GetSystemTitle() : context.ServerSystemTitle;
    title.Set(sourceTitle.GetData(), sourceTitle.GetSize());
    if (command == DLMS_COMMAND_GENERAL_GLO_CIPHERING || command == DLMS_COMMAND_GENERAL_DED_CIPHERING)
    {
        if (GXHelpers::GetObjectCount(packet, length) != 0 || length > packet.Available())
        {
            return DLMS_ERROR_CODE_INVALID_PARAMETER;
        }
        if (length != 0)
        {
            title.Clear();
            title.Set(&packet, packet.GetPosition(), length);
        }
    }
    if (GXHelpers::GetObjectCount(packet, length) != 0 || length != packet.Available() || length < 5 ||
        packet.GetUInt8(&control) != 0 || packet.GetUInt32(&counter) != 0)
    {
        return DLMS_ERROR_CODE_INVALID_PARAMETER;
    }
    CGXCryptoKeyParameter args;
    args.SetCommand(command);
    args.SetOperation(DLMS_EHS_OPERATION_GMAC_DECRYPT);
    args.SetSecuritySuite((DLMS_SECURITY_SUITE)(control & 3));
    args.SetSecurity((DLMS_SECURITY)(control & 0x30));
    args.SetSystemTitle(title);
    args.SetInvocationCounter(counter);
    args.GetEncrypted().Set(value.GetData() + value.GetPosition(), value.Available());
    ret = TranslatorKeys(context, args);
    if (ret != 0) { return ret; }
    CGXByteBuffer result;
    if (context.OnCrypto != NULL)
    {
        ret = context.OnCrypto(context.State, args);
        if (ret == 0) { result.Set(&args.GetPlainText()); }
    }
    else
    {
        CGXCipher cipher(context.Cipher.GetSystemTitle());
        cipher.SetSecuritySuite(args.GetSecuritySuite());
        cipher.SetAuthenticationKey(args.GetAuthenticationKey());
        result.Set(&args.GetEncrypted());
        bool dedicated = command == DLMS_COMMAND_GENERAL_DED_CIPHERING ||
            (command >= DLMS_COMMAND_DED_GET_REQUEST && command <= DLMS_COMMAND_DED_METHOD_RESPONSE) ||
            command == DLMS_COMMAND_DED_INITIATE_REQUEST || command == DLMS_COMMAND_DED_INITIATE_RESPONSE ||
            command == DLMS_COMMAND_DED_READ_REQUEST || command == DLMS_COMMAND_DED_READ_RESPONSE ||
            command == DLMS_COMMAND_DED_WRITE_REQUEST || command == DLMS_COMMAND_DED_WRITE_RESPONSE;
        CGXByteBuffer& key = dedicated ? context.Cipher.GetDedicatedKey() : args.GetBlockCipherKey();
        DLMS_SECURITY security;
        DLMS_SECURITY_SUITE suite;
        uint64_t invocation;
        ret = cipher.Decrypt(title, key, result, security, suite, invocation);
    }
    if (ret == 0)
    {
        plain.Clear();
        ret = plain.Set(&result, result.GetPosition(), result.Available());
    }
    return ret;
}

int CGXDLMSTranslator::DecryptGeneralPdu(CGXByteBuffer& value, CGXDLMSTranslatorContext& context, CGXByteBuffer& plain)
{
    TranslatorGeneralPacket packet;
    if (!packet.Parse(value) || packet.originator.GetSize() != 8 || packet.recipient.GetSize() != 8)
    {
        return DLMS_ERROR_CODE_INVALID_PARAMETER;
    }
    if ((context.ServerSystemTitle.GetSize() != 0 &&
        (context.ServerSystemTitle.GetSize() != 8 || memcmp(context.ServerSystemTitle.GetData(), packet.originator.GetData(), 8) != 0)) ||
        context.Cipher.GetSystemTitle().GetSize() != 8 || memcmp(context.Cipher.GetSystemTitle().GetData(), packet.recipient.GetData(), 8) != 0)
    {
        return DLMS_ERROR_CODE_INVALID_DECIPHERING_ERROR;
    }
    DLMS_SECURITY_SUITE suite = context.Cipher.GetSecuritySuite();
    if (suite != DLMS_SECURITY_SUITE_V1 && suite != DLMS_SECURITY_SUITE_V2) { return DLMS_ERROR_CODE_INVALID_PARAMETER; }
    unsigned long coordinateSize = suite == DLMS_SECURITY_SUITE_V2 ? 48 : 32;
    if (packet.command == 0xDF)
    {
        if (packet.signature.GetSize() != 2 * coordinateSize) { return DLMS_ERROR_CODE_INVALID_PARAMETER; }
        CGXPublicKey peer = context.Cipher.GetSigningKeyPair().first;
        CGXPrivateKey local;
        int ret = TranslatorEccKeys(context, DLMS_CERTIFICATE_TYPE_DIGITAL_SIGNATURE, packet.originator, packet.recipient, peer, local);
        if (ret != 0 || peer.GetRawValue().GetSize() == 0) { return ret == 0 ? DLMS_ERROR_CODE_INVALID_PARAMETER : ret; }
        CGXByteBuffer signedData;
        signedData.Set(packet.header.GetData(), packet.header.GetSize());
        signedData.Set(packet.content.GetData(), packet.content.GetSize());
        bool valid = false;
        CGXEcdsa verifier(peer);
        ret = verifier.Verify(packet.signature, signedData, valid);
        if (ret != 0 || !valid) { return DLMS_ERROR_CODE_INVALID_DECIPHERING_ERROR; }
        unsigned char command = packet.content.GetData()[0];
        if (command == DLMS_COMMAND_GLO_GET_REQUEST || command == DLMS_COMMAND_GLO_GET_RESPONSE ||
            command == DLMS_COMMAND_GLO_SET_REQUEST || command == DLMS_COMMAND_GLO_SET_RESPONSE ||
            command == DLMS_COMMAND_GLO_METHOD_REQUEST || command == DLMS_COMMAND_GLO_METHOD_RESPONSE ||
            command == DLMS_COMMAND_GENERAL_GLO_CIPHERING || command == DLMS_COMMAND_GENERAL_DED_CIPHERING ||
            (command >= DLMS_COMMAND_DED_GET_REQUEST && command <= DLMS_COMMAND_DED_METHOD_RESPONSE))
        {
            CGXDLMSTranslatorContext nested(context.Cipher);
            nested.ServerSystemTitle.Set(packet.originator.GetData(), 8);
            nested.OnKeys = context.OnKeys;
            nested.OnCrypto = context.OnCrypto;
            nested.State = context.State;
            return DecryptPdu(packet.content, nested, plain);
        }
        plain.Clear();
        return plain.Set(packet.content.GetData(), packet.content.GetSize());
    }
    unsigned char control;
    unsigned long counter;
    if (packet.content.GetUInt8(&control) != 0 || packet.content.GetUInt32(&counter) != 0 ||
        (control & 3) != suite || (control & 0xCC) != 0 || (control & 0x30) == 0)
    {
        return DLMS_ERROR_CODE_INVALID_PARAMETER;
    }
    CGXCryptoKeyParameter args;
    args.SetCommand(packet.command);
    args.SetOperation(DLMS_EHS_OPERATION_GMAC_DECRYPT);
    args.SetSecuritySuite(suite);
    args.SetSecurity((DLMS_SECURITY)(control & 0x30));
    args.SetSystemTitle(packet.originator);
    args.SetRecipientSystemTitle(packet.recipient);
    args.SetInvocationCounter(counter);
    args.SetTransactionId(packet.transaction);
    args.GetEncrypted().Set(value.GetData() + value.GetPosition(), value.Available());
    int ret = TranslatorKeys(context, args);
    if (ret != 0) { return ret; }
    if (context.OnCrypto != NULL)
    {
        ret = context.OnCrypto(context.State, args);
        if (ret == 0)
        {
            plain.Clear();
            plain.Set(args.GetPlainText().GetData(), args.GetPlainText().GetSize());
        }
        return ret;
    }
    CGXByteBuffer blockKey;
    blockKey.Set(args.GetBlockCipherKey().GetData(), args.GetBlockCipherKey().GetSize());
    if (packet.keyChoice == 0 && packet.keyId == 1)
    {
        blockKey.Clear();
        blockKey.Set(context.BroadcastBlockCipherKey.GetData(), context.BroadcastBlockCipherKey.GetSize());
    }
    else if (packet.keyChoice == 1)
    {
        blockKey.Clear();
        ret = CGXDLMSSecureClient::Decrypt(context.KeyEncryptionKey, packet.keyData, blockKey);
        if (ret != 0) { return ret; }
    }
    else if (packet.keyChoice == 2)
    {
        CGXPublicKey peer = context.Cipher.GetKeyAgreementKeyPair().first;
        CGXPrivateKey privateKey = context.Cipher.GetKeyAgreementKeyPair().second;
        ret = TranslatorEccKeys(context, DLMS_CERTIFICATE_TYPE_KEY_AGREEMENT, packet.originator, packet.recipient, peer, privateKey);
        if (ret != 0) { return ret; }
        if (packet.scheme == 1)
        {
            if (packet.keyData.GetSize() != 4 * coordinateSize) { return DLMS_ERROR_CODE_INVALID_PARAMETER; }
            CGXByteBuffer signedPoint, signature, rawPoint;
            signedPoint.SetUInt8(1);
            signedPoint.Set(packet.keyData.GetData(), 2 * coordinateSize);
            signature.Set(packet.keyData.GetData() + 2 * coordinateSize, 2 * coordinateSize);
            CGXPublicKey signingKey = context.Cipher.GetSigningKeyPair().first;
            CGXPrivateKey unused;
            ret = TranslatorEccKeys(context, DLMS_CERTIFICATE_TYPE_DIGITAL_SIGNATURE, packet.originator, packet.recipient, signingKey, unused);
            if (ret != 0 || signingKey.GetRawValue().GetSize() == 0) { return ret == 0 ? DLMS_ERROR_CODE_INVALID_PARAMETER : ret; }
            CGXEcdsa verifier(signingKey);
            bool valid = false;
            ret = verifier.Verify(signature, signedPoint, valid);
            if (ret != 0 || !valid) { return DLMS_ERROR_CODE_INVALID_DECIPHERING_ERROR; }
            rawPoint.SetUInt8(4);
            rawPoint.Set(packet.keyData.GetData(), 2 * coordinateSize);
            ret = CGXPublicKey::FromRawBytes(rawPoint, peer);
            if (ret != 0) { return ret; }
        }
        if (peer.GetRawValue().GetSize() != 2 * coordinateSize + 1 || privateKey.GetRawValue().GetSize() != coordinateSize)
        {
            return DLMS_ERROR_CODE_INVALID_PARAMETER;
        }
        CGXEcdsa agreement(privateKey);
        CGXByteBuffer secret, kdf, hash;
        ret = agreement.GenerateSecret(peer, secret);
        if (ret != 0) { return ret; }
        kdf.SetUInt32(1);
        kdf.Set(secret.GetData(), secret.GetSize());
        kdf.SetHexString2("608574050803");
        kdf.SetUInt8(suite == DLMS_SECURITY_SUITE_V2 ? 1 : 0);
        kdf.Set(packet.originator.GetData(), 8);
        if (packet.scheme == 2)
        {
            GXHelpers::SetObjectCount(packet.transaction.GetSize(), kdf);
            kdf.Set(packet.transaction.GetData(), packet.transaction.GetSize());
        }
        kdf.Set(packet.recipient.GetData(), 8);
        ret = suite == DLMS_SECURITY_SUITE_V2 ? CGXDLMSSha384::Hash(kdf, hash) : CGXDLMSSha256::Hash(kdf, hash);
        if (ret != 0) { return ret; }
        blockKey.Clear();
        blockKey.Set(hash.GetData(), suite == DLMS_SECURITY_SUITE_V2 ? 32 : 16);
    }
    unsigned long keySize = suite == DLMS_SECURITY_SUITE_V2 ? 32 : 16;
    bool authenticated = (control & DLMS_SECURITY_AUTHENTICATION) != 0;
    bool encrypted = (control & DLMS_SECURITY_ENCRYPTION) != 0;
    if (blockKey.GetSize() != keySize || args.GetAuthenticationKey().GetSize() != keySize ||
        (authenticated && packet.content.Available() < 12))
    {
        return DLMS_ERROR_CODE_INVALID_PARAMETER;
    }
#ifdef DLMS_USE_AES_HARDWARE_SECURITY_MODULE
    return DLMS_ERROR_CODE_NOT_IMPLEMENTED;
#else
    uint32_t expandedKeys[61] = { 0 };
    unsigned int roundKeys[61] = { 0 };
    unsigned char h[16] = { 0 }, j0[16] = { 0 }, tag[16] = { 0 };
    ret = CGXCipher::Int(expandedKeys, blockKey.GetData(), (unsigned short)(keySize * 8));
    if (ret != 0) { return ret; }
    // uint32_t can be unsigned long on C++98 embedded toolchains.
    for (unsigned int index = 0; index != 60; ++index) { roundKeys[index] = (unsigned int)expandedKeys[index]; }
    roundKeys[60] = suite == DLMS_SECURITY_SUITE_V2 ? 14 : 10;
    CGXCipher::AesEncrypt(roundKeys, roundKeys[60], h, h);
    memcpy(j0, packet.originator.GetData(), 8);
    j0[8] = (unsigned char)(counter >> 24);
    j0[9] = (unsigned char)(counter >> 16);
    j0[10] = (unsigned char)(counter >> 8);
    j0[11] = (unsigned char)counter;
    j0[15] = 1;
    unsigned long length = packet.content.Available() - (authenticated ? 12 : 0);
    CGXByteBuffer aad, result;
    unsigned char* content = packet.content.GetData() + packet.content.GetPosition();
    if (authenticated)
    {
        aad.SetUInt8(control);
        aad.Set(args.GetAuthenticationKey().GetData(), keySize);
        aad.Set(packet.header.GetData(), packet.header.GetSize());
        if (!encrypted) { aad.Set(content, length); }
        CGXCipher::AesGcmGhash(h, aad.GetData(), aad.GetSize(), content, encrypted ? length : 0, tag);
        CGXCipher::Gctr(roundKeys, j0, tag, 16, NULL);
        unsigned char difference = 0;
        for (unsigned int pos = 0; pos != 12; ++pos) { difference |= tag[pos] ^ content[length + pos]; }
        if (difference != 0) { return DLMS_ERROR_CODE_INVALID_TAG; }
    }
    result.Set(content, length);
    if (encrypted) { CGXCipher::AesGcmGctr(roundKeys, j0, result.GetData(), result.GetSize(), NULL); }
    plain.Clear();
    return plain.Set(result.GetData(), result.GetSize());
#endif
}

int CGXDLMSTranslator::PduToXml(CGXByteBuffer& value, CGXDLMSTranslatorContext& context, std::string& output)
{
    CGXDLMSTranslatorStructure xml(m_OutputType, m_OmitXmlNameSpace, m_Hex, m_ShowStringAsHex, m_Comments, m_Tags);
    return PduToXml(&xml, value, m_OmitXmlDeclaration, m_OmitXmlNameSpace, true, output, &context);
}

int CGXDLMSTranslator::GeneralPduToXml(CGXByteBuffer& value, CGXDLMSTranslatorContext* context, CGXDLMSTranslatorStructure* xml)
{
    TranslatorGeneralPacket packet;
    if (!packet.Parse(value)) { return DLMS_ERROR_CODE_INVALID_PARAMETER; }
    xml->AppendStartTag(packet.command);
    std::string transaction = packet.transaction.ToHexString(false);
    transaction.insert(0, 16 - transaction.size(), '0');
    xml->AppendLine(DLMS_TRANSLATOR_TAGS_TRANSACTION_ID, "", transaction);
    std::string text = packet.originator.ToHexString(false);
    xml->AppendLine(DLMS_TRANSLATOR_TAGS_ORIGINATOR_SYSTEM_TITLE, "", text);
    text = packet.recipient.ToHexString(false);
    xml->AppendLine(DLMS_TRANSLATOR_TAGS_RECIPIENT_SYSTEM_TITLE, "", text);
    text = packet.date.ToHexString(false);
    xml->AppendLine(DLMS_TRANSLATOR_TAGS_DATE_TIME, "", text);
    text = packet.other.ToHexString(false);
    xml->AppendLine(DLMS_TRANSLATOR_TAGS_OTHER_INFORMATION, "", text);
    if (packet.keyChoice == 2)
    {
        xml->AppendStartTag(DLMS_TRANSLATOR_TAGS_KEY_INFO);
        xml->AppendStartTag(DLMS_TRANSLATOR_TAGS_AGREED_KEY);
        xml->IntegerToHex((long)packet.scheme, 2, text);
        xml->AppendLine(DLMS_TRANSLATOR_TAGS_KEY_PARAMETERS, "", text);
        text = packet.keyData.ToHexString(false);
        xml->AppendLine(DLMS_TRANSLATOR_TAGS_KEY_CIPHERED_DATA, "", text);
        xml->AppendEndTag(DLMS_TRANSLATOR_TAGS_AGREED_KEY);
        xml->AppendEndTag(DLMS_TRANSLATOR_TAGS_KEY_INFO);
    }
    if (context != NULL)
    {
        CGXByteBuffer decrypted;
        int ret = DecryptGeneralPdu(value, *context, decrypted);
        if (ret != 0) { return ret; }
        if (m_Comments)
        {
            xml->StartComment("Decrypt data: " + decrypted.ToHexString());
            std::string ignored;
            ret = PduToXml(xml, decrypted, true, m_OmitXmlNameSpace, false, ignored, context);
            xml->EndComment();
            if (ret != 0) { return ret; }
        }
    }
    text = packet.content.ToHexString(false);
    xml->AppendLine(packet.command == 0xDF ? DLMS_TRANSLATOR_TAGS_CONTENT : DLMS_TRANSLATOR_TAGS_CIPHERED_CONTENT, "", text);
    if (packet.command == 0xDF)
    {
        text = packet.signature.ToHexString(false);
        xml->AppendLine(DLMS_TRANSLATOR_TAGS_SIGNATURE, "", text);
    }
    xml->AppendEndTag(packet.command);
    value.SetPosition(value.GetSize());
    return 0;
}

int CGXDLMSTranslator::AssociationPduToXml(unsigned char command, CGXByteBuffer& value,
    CGXDLMSTranslatorContext* context, CGXDLMSTranslatorStructure* xml)
{
    unsigned long length;
    int ret = GXHelpers::GetObjectCount(value, length);
    if (ret != 0 || length > value.Available()) { return ret == 0 ? DLMS_ERROR_CODE_FALSE : ret; }
    unsigned long end = value.GetPosition() + length;
    xml->AppendStartTag(command);
    while (value.GetPosition() < end)
    {
        unsigned char tag;
        if ((ret = value.GetUInt8(&tag)) != 0 || (ret = GXHelpers::GetObjectCount(value, length)) != 0 || length > end - value.GetPosition())
        {
            return ret == 0 ? DLMS_ERROR_CODE_INVALID_PARAMETER : ret;
        }
        CGXByteBuffer field;
        field.Set(value.GetData() + value.GetPosition(), length);
        value.SetPosition(value.GetPosition() + length);
        std::string text;
        if (tag == 0xA1)
        {
            if (length != 9 || field.GetData()[0] != 6 || field.GetData()[1] != 7) { return DLMS_ERROR_CODE_INVALID_PARAMETER; }
            unsigned char name = field.GetData()[8];
            if (name < 1 || name > 4) { return DLMS_ERROR_CODE_INVALID_PARAMETER; }
            static const char* contexts[] = { "LN", "SN", "LN_WITH_CIPHERING", "SN_WITH_CIPHERING" };
            if (m_OutputType == DLMS_TRANSLATOR_OUTPUT_TYPE_SIMPLE_XML) { text = contexts[name - 1]; }
            else { text = GXHelpers::IntToString(name); }
            xml->AppendLine(TRANSLATOR_GENERAL_TAGS_APPLICATION_CONTEXT_NAME, "", text);
        }
        else if ((command == DLMS_COMMAND_AARE && (tag == 0xA2 || tag == 0xA7)) ||
            (command == DLMS_COMMAND_AARQ && tag == 0xA9))
        {
            if (length != 3 || field.GetData()[0] != 2 || field.GetData()[1] != 1) { return DLMS_ERROR_CODE_INVALID_PARAMETER; }
            xml->IntegerToHex((long)field.GetData()[2], 2, text);
            unsigned long identifier = tag == 0xA2 ? TRANSLATOR_GENERAL_TAGS_ASSOCIATION_RESULT :
                tag == 0xA7 ? TRANSLATOR_GENERAL_TAGS_RESPONDING_AE_INVOCATION_ID :
                TRANSLATOR_GENERAL_TAGS_CALLING_AE_INVOCATION_ID;
            xml->AppendLine(identifier, "", text);
        }
        else if (tag == 0xA3 && command == DLMS_COMMAND_AARE)
        {
            if (length != 5 || (field.GetData()[0] != 0xA1 && field.GetData()[0] != 0xA2) ||
                field.GetData()[1] != 3 || field.GetData()[2] != 2 || field.GetData()[3] != 1)
            {
                return DLMS_ERROR_CODE_INVALID_PARAMETER;
            }
            xml->AppendStartTag(TRANSLATOR_GENERAL_TAGS_RESULT_SOURCE_DIAGNOSTIC);
            xml->IntegerToHex((long)field.GetData()[4], 2, text);
            xml->AppendLine(field.GetData()[0] == 0xA1 ? TRANSLATOR_GENERAL_TAGS_ACSE_SERVICE_USER : TRANSLATOR_GENERAL_TAGS_ACSE_SERVICE_PROVIDER, "", text);
            xml->AppendEndTag(TRANSLATOR_GENERAL_TAGS_RESULT_SOURCE_DIAGNOSTIC);
        }
        else if (tag == 0x8A || tag == 0x88)
        {
            if (length != 2 || field.GetData()[0] != 7) { return DLMS_ERROR_CODE_INVALID_PARAMETER; }
            text = GXHelpers::IntToString(field.GetData()[1] >> 7);
            xml->AppendLine(tag, "", text);
        }
        else if (tag == 0x8B || tag == 0x89)
        {
            if (length != 7 || field.GetData()[6] > 7) { return DLMS_ERROR_CODE_INVALID_PARAMETER; }
            static const char* mechanisms[] = { "None", "Low", "High", "HighMD5", "HighSHA1", "HighGMAC", "HighSHA256", "HighECDSA" };
            text = m_OutputType == DLMS_TRANSLATOR_OUTPUT_TYPE_SIMPLE_XML ? mechanisms[field.GetData()[6]] : GXHelpers::IntToString(field.GetData()[6]);
            xml->AppendLine(tag, "", text);
        }
        else if (tag == 0xBE || tag == 0xAC || tag == 0xAA || tag == 0xA6 || tag == 0xA4)
        {
            unsigned char inner;
            unsigned long count;
            if (field.GetUInt8(&inner) != 0 || GXHelpers::GetObjectCount(field, count) != 0 || count != field.Available())
            {
                return DLMS_ERROR_CODE_INVALID_PARAMETER;
            }
            if (tag == 0xBE)
            {
                if (inner != 4) { return DLMS_ERROR_CODE_INVALID_PARAMETER; }
                CGXByteBuffer application;
                application.Set(field.GetData() + field.GetPosition(), count);
                std::string ignored;
                ret = PduToXml(xml, application, true, m_OmitXmlNameSpace, false, ignored, context);
                if (ret != 0) { return ret; }
            }
            else
            {
                bool authentication = tag == 0xAC || tag == 0xAA;
                if (inner != (authentication ? 0x80 : 4)) { return DLMS_ERROR_CODE_INVALID_PARAMETER; }
                text = field.ToHexString(field.GetPosition(), count, false);
                unsigned long identifier = tag == 0xAA ? (unsigned long)TRANSLATOR_GENERAL_TAGS_RESPONDING_AUTHENTICATION : tag;
                xml->AppendLine(identifier, "", text);
            }
        }
        else { return DLMS_ERROR_CODE_INVALID_PARAMETER; }
    }
    xml->AppendEndTag(command);
    return 0;
}

int CGXDLMSTranslator::XmlToData(const std::string& xml, CGXByteBuffer& data)
{
    TranslatorXmlReader reader(xml);
    TranslatorElement root;
    if (!reader.Element(root, 0) || !reader.Finished())
    {
        return DLMS_ERROR_CODE_INVALID_PARAMETER;
    }
    CGXByteBuffer encoded;
    std::map<std::string, unsigned long> tags;
    TranslatorDataTags(m_OutputType, tags);
    int ret = EncodeTranslatorData(root, tags,
        m_OutputType == DLMS_TRANSLATOR_OUTPUT_TYPE_SIMPLE_XML, m_Hex, m_ShowStringAsHex, encoded);
    if (ret == 0)
    {
        data.Clear();
        ret = data.Set(&encoded);
    }
    return ret;
}

int CGXDLMSTranslator::GetDlmsFraming(CGXByteBuffer& value, DLMS_INTERFACE_TYPE& type)
{
    unsigned long pos = value.GetPosition();
    unsigned long remaining = value.GetSize() - pos;
    if (remaining != 0 && value.GetData()[pos] == 0x7E)
    {
        type = DLMS_INTERFACE_TYPE_HDLC;
        return 0;
    }
    if (remaining >= 2 && value.GetData()[pos] == 0 && value.GetData()[pos + 1] == 1)
    {
        type = DLMS_INTERFACE_TYPE_WRAPPER;
        return 0;
    }
    if (remaining != 0 && value.GetData()[pos] == 2)
    {
        type = DLMS_INTERFACE_TYPE_PLC;
        return 0;
    }
    if (remaining != 0 && value.GetData()[pos] == 0x68)
    {
        type = DLMS_INTERFACE_TYPE_WIRED_MBUS;
        return 0;
    }
    if (remaining >= 4 && (value.GetData()[pos] >> 6) == 1 && (value.GetData()[pos] & 15) <= 8)
    {
        type = DLMS_INTERFACE_TYPE_COAP;
        return 0;
    }
    if (remaining >= 2)
    {
        unsigned int marker = ((unsigned int)value.GetData()[pos] << 8) | value.GetData()[pos + 1];
        if (marker == 0x6C6C || marker == 0x3A3A || marker == 0x5656 || marker == 0x7171 ||
            marker == 0x1D1D || marker == 0x4B4B || marker == 0x2727)
        {
            type = DLMS_INTERFACE_TYPE_PLC_HDLC;
            return 0;
        }
        unsigned char command = value.GetData()[pos + 1] & 0x4F;
        if (remaining >= 20 && (command == DLMS_MBUS_COMMAND_SND_NR || command == DLMS_MBUS_COMMAND_SND_UD2 ||
            command == DLMS_MBUS_COMMAND_RSP_UD))
        {
            type = DLMS_INTERFACE_TYPE_WIRELESS_MBUS;
            return 0;
        }
    }
    return DLMS_ERROR_CODE_INVALID_PARAMETER;
}

int CGXDLMSTranslator::GetPdu(CGXByteBuffer& value, CGXByteBuffer& pdu)
{
    DLMS_INTERFACE_TYPE type;
    int ret = GetDlmsFraming(value, type);
    if (ret != 0)
    {
        return ret;
    }
    return GetPdu(value, type, pdu);
}

int CGXDLMSTranslator::GetPdu(CGXByteBuffer& value, DLMS_INTERFACE_TYPE type, CGXByteBuffer& pdu)
{
    int ret = 0;
    unsigned long frameStart = value.GetPosition();
    bool continuation = m_PduFrames.GetSize() != 0;
    if (type == DLMS_INTERFACE_TYPE_PRIME_DC_WRAPPER) { type = DLMS_INTERFACE_TYPE_WRAPPER; }
    if (type == DLMS_INTERFACE_TYPE_HDLC_WITH_MODE_E) { type = DLMS_INTERFACE_TYPE_HDLC; }
    if (type == DLMS_INTERFACE_TYPE_PDU || type == DLMS_INTERFACE_TYPE_SMS)
    {
        unsigned long prefix = type == DLMS_INTERFACE_TYPE_SMS ? 2 : 0;
        if (value.Available() <= prefix) { return DLMS_ERROR_CODE_FALSE; }
        pdu.Clear();
        ret = pdu.Set(value.GetData() + value.GetPosition() + prefix, value.Available() - prefix);
        if (ret == 0) { value.SetPosition(value.GetSize()); }
        m_MultipleFrames = false;
        return ret;
    }
    if (type == DLMS_INTERFACE_TYPE_COAP)
    {
        unsigned long start = value.GetPosition();
        if (value.Available() < 4) { return DLMS_ERROR_CODE_FALSE; }
        if ((value.GetData()[start] >> 6) != 1 || (value.GetData()[start] & 15) > 8)
        {
            return DLMS_ERROR_CODE_INVALID_PARAMETER;
        }
        unsigned long pos = start + 4 + (value.GetData()[start] & 15);
        if (pos > value.GetSize()) { return DLMS_ERROR_CODE_FALSE; }
        unsigned long option = 0;
        m_MultipleFrames = false;
        while (pos < value.GetSize())
        {
            unsigned char header = value.GetData()[pos++];
            if (header == 0xFF)
            {
                if (pos == value.GetSize()) { return DLMS_ERROR_CODE_INVALID_PARAMETER; }
                pdu.Clear();
                ret = pdu.Set(value.GetData() + pos, value.GetSize() - pos);
                value.SetPosition(value.GetSize());
                return ret;
            }
            unsigned long delta = header >> 4, length = header & 15;
            if (delta == 15 || length == 15) { return DLMS_ERROR_CODE_INVALID_PARAMETER; }
            unsigned long* fields[] = { &delta, &length };
            for (unsigned int index = 0; index != 2; ++index)
            {
                if (*fields[index] == 13)
                {
                    if (pos >= value.GetSize()) { return DLMS_ERROR_CODE_FALSE; }
                    *fields[index] = value.GetData()[pos++] + 13;
                }
                else if (*fields[index] == 14)
                {
                    if (value.GetSize() - pos < 2) { return DLMS_ERROR_CODE_FALSE; }
                    *fields[index] = ((unsigned long)value.GetData()[pos] << 8) + value.GetData()[pos + 1] + 269;
                    pos += 2;
                }
            }
            if (length > value.GetSize() - pos || option + delta > 65535) { return DLMS_ERROR_CODE_INVALID_PARAMETER; }
            option += delta;
            if (option == 23 || option == 27)
            {
                if (length > 3) { return DLMS_ERROR_CODE_INVALID_PARAMETER; }
                unsigned long block = 0;
                for (unsigned long index = 0; index < length; ++index) { block = (block << 8) | value.GetData()[pos + index]; }
                m_MultipleFrames = (block & 8) != 0;
            }
            pos += length;
        }
        return DLMS_ERROR_CODE_FALSE;
    }
    if (type == DLMS_INTERFACE_TYPE_WIRED_MBUS)
    {
        unsigned long start = value.GetPosition();
        if (value.Available() < 4) { return DLMS_ERROR_CODE_FALSE; }
        unsigned int length = value.GetData()[start + 1];
        if (value.GetData()[start + 2] != length || value.GetData()[start + 3] != 0x68 || length < 5)
        {
            return DLMS_ERROR_CODE_INVALID_PARAMETER;
        }
        if (value.Available() < length + 6) { return DLMS_ERROR_CODE_FALSE; }
        if (value.GetData()[start + length + 5] != 0x16) { return DLMS_ERROR_CODE_INVALID_PARAMETER; }
        unsigned char checksum = 0;
        for (unsigned int index = 0; index < length; ++index) { checksum += value.GetData()[start + 4 + index]; }
        if (checksum != value.GetData()[start + length + 4]) { return DLMS_ERROR_CODE_WRONG_CRC; }
        m_MultipleFrames = value.GetData()[start + 6] == 0;
        pdu.Clear();
        ret = pdu.Set(value.GetData() + start + 9, length - 5);
        value.SetPosition(start + length + 6);
        return ret;
    }
    CGXDLMSSettings settings(true);
    settings.SetInterfaceType(type);
    CGXReplyData reply;
    CGXDLMSTranslatorStructure xml(m_OutputType, m_OmitXmlNameSpace, m_Hex, m_ShowStringAsHex, m_Comments, m_Tags);
    reply.SetXml(&xml);
    unsigned char frame = 0;
    // A trace can start at any sequence number. Seed the temporary decoder's
    // sequence expectations from this frame while retaining its CRC checks.
    if (type == DLMS_INTERFACE_TYPE_HDLC || type == DLMS_INTERFACE_TYPE_PLC_HDLC)
    {
        unsigned long target, source;
        CGXByteBuffer inner;
        CGXByteBuffer* header = &value;
        if (type == DLMS_INTERFACE_TYPE_PLC_HDLC && value.Available() >= 14)
        {
            inner.Set(value.GetData() + value.GetPosition() + 7, value.Available() - 7);
            header = &inner;
        }
        unsigned char control;
        if (GetHdlcAddressInfo(*header, target, source, control) == 0 && (control & 1) == 0)
        {
            unsigned int nr = (control >> 5) & 7, ns = (control >> 1) & 7;
            for (unsigned int index = 0; index < nr; ++index) { settings.GetNextSend(0); }
            for (unsigned int index = 0; index < ns; ++index)
            {
                settings.CheckFrame((unsigned char)((nr << 5) | 0x10 | (index << 1)));
            }
        }
    }
    switch (type)
    {
    case DLMS_INTERFACE_TYPE_HDLC:
        ret = CGXDLMS::GetHdlcData(true, settings, value, reply, frame, NULL);
        break;
    case DLMS_INTERFACE_TYPE_WRAPPER:
        ret = CGXDLMS::GetTcpData(settings, value, reply, NULL);
        break;
    case DLMS_INTERFACE_TYPE_PLC:
        ret = CGXDLMS::GetPlcData(settings, value, reply);
        break;
    case DLMS_INTERFACE_TYPE_PLC_HDLC:
        ret = CGXDLMS::GetPlcHdlcData(settings, value, reply, &frame);
        break;
    case DLMS_INTERFACE_TYPE_WIRELESS_MBUS:
        ret = CGXDLMS::GetMBusData(settings, value, reply);
        break;
    default: return DLMS_ERROR_CODE_INVALID_PARAMETER;
    }
    m_MultipleFrames = (reply.GetMoreData() & DLMS_DATA_REQUEST_TYPES_FRAME) != 0;
    if (ret == 0 && !reply.IsComplete())
    {
        return DLMS_ERROR_CODE_FALSE;
    }
    if (ret == 0 && (type == DLMS_INTERFACE_TYPE_PLC || type == DLMS_INTERFACE_TYPE_PLC_HDLC))
    {
        pdu.Clear();
        return pdu.Set(&reply.GetData());
    }
    if (ret == 0 && reply.GetPacketLength() >= (int)value.GetPosition())
    {
        pdu.Clear();
        // Only the first I-frame has LLC bytes. Continuation payload can itself
        // begin with E6 E6 00 and must not be mistaken for another LLC header.
        if (type == DLMS_INTERFACE_TYPE_HDLC && continuation && (frame & 1) == 0)
        {
            CGXByteBuffer header;
            header.Set(value.GetData() + frameStart, value.GetSize() - frameStart);
            header.SetPosition(3);
            unsigned long address;
            if (CGXDLMS::GetHDLCAddress(header, address) != 0 || CGXDLMS::GetHDLCAddress(header, address) != 0)
            {
                return DLMS_ERROR_CODE_INVALID_PARAMETER;
            }
            unsigned long payload = frameStart + header.GetPosition() + 3;
            if (payload > (unsigned long)reply.GetPacketLength()) { return DLMS_ERROR_CODE_INVALID_PARAMETER; }
            value.SetPosition(payload);
        }
        // The LLC reply header differs from the client LLC header used above.
        if (type == DLMS_INTERFACE_TYPE_HDLC && !continuation && value.Available() >= 3 &&
            value.GetData()[value.GetPosition()] == 0xE6 &&
            (value.GetData()[value.GetPosition() + 1] == 0xE6 || value.GetData()[value.GetPosition() + 1] == 0xE7) &&
            value.GetData()[value.GetPosition() + 2] == 0)
        {
            value.SetPosition(value.GetPosition() + 3);
        }
        unsigned long count = reply.GetPacketLength() - value.GetPosition();
        ret = pdu.Set(&value, value.GetPosition(), count);
        if (type == DLMS_INTERFACE_TYPE_HDLC && count != 0)
        {
            value.SetPosition(value.GetPosition() + 3);
        }
    }
    return ret;
}

namespace
{
    /** @brief Escape transport option text without treating it as application XML. */
    std::string TranslatorTransportText(const unsigned char* value, unsigned long count)
    {
        std::string result;
        for (unsigned long pos = 0; pos != count; ++pos)
        {
            switch (value[pos])
            {
            case '&': result += "&amp;"; break;
            case '<': result += "&lt;"; break;
            case '>': result += "&gt;"; break;
            case '"': result += "&quot;"; break;
            case '\'': result += "&apos;"; break;
            default: result += (char)value[pos]; break;
            }
        }
        return result;
    }

    /** @brief Render validated RFC 7252 header/options; token formatting does not depend on host integer width. */
    std::string TranslatorCoapMetadata(const unsigned char* data, unsigned long size)
    {
        if (size < 4 || (data[0] & 15) > 8 || size < 4UL + (data[0] & 15)) { return ""; }
        unsigned int detail = data[1] & 31, category = data[1] >> 5;
        static const char* method[] = { "None", "Get", "Post", "Put", "Delete", "Fetch", "Patch", "IPatch" };
        static const char* success[] = { "None", "Created", "Deleted", "Valid", "Changed", "Content" };
        static const char* client[] = { "BadRequest", "Unauthorized", "BadOption", "Forbidden", "NotFound", "MethodNotAllowed", "NotAcceptable", "", "RequestEntityIncomplete", "Conflict", "", "", "PreconditionFailed", "RequestEntityTooLarge", "", "UnsupportedContentFormat" };
        static const char* server[] = { "Internal", "NotImplemented", "BadGateway", "ServiceUnavailable", "GatewayTimeout", "ProxyingNotSupported" };
        static const char* signaling[] = { "Unassigned", "CSM", "Ping", "Pong", "Release", "Abort" };
        const char* prefix = category == 0 ? "Method" : category == 2 ? "Success" : category == 4 ? "ClientError" : category == 5 ? "ServerError" : category == 7 ? "Signaling" : "Unknown";
        const char* name = category == 0 && detail < 8 ? method[detail] : category == 2 && detail < 6 ? success[detail] :
            category == 2 && detail == 31 ? "Continue" : category == 4 && detail < 16 ? client[detail] :
            category == 5 && detail < 6 ? server[detail] : category == 7 && detail < 6 ? signaling[detail] : "";
        std::ostringstream result;
        result << "<Code Value=\"" << prefix << '.';
        if (*name) { result << name; } else { result << detail; }
        result << "\" />\r\n<MessageId Value=\"" << (((unsigned int)data[2] << 8) | data[3]) << "\" />\r\n<Token Value=\"";
        CGXByteBuffer token;
        token.Set(data + 4, data[0] & 15);
        std::string tokenText = token.ToHexString(false);
        std::string::size_type nonzero = tokenText.find_first_not_of('0');
        result << (nonzero == std::string::npos ? "0" : tokenText.substr(nonzero)) << "\" />\r\n";
        unsigned long pos = 4 + (data[0] & 15), option = 0;
        std::string host, path, unknown;
        unsigned long port = 0, content = 0, none = 0, age = 0, blockNumber = 0;
        bool more = false;
        while (pos < size && data[pos] != 0xFF)
        {
            unsigned char header = data[pos++];
            unsigned long delta = header >> 4, length = header & 15;
            unsigned long* fields[] = { &delta, &length };
            for (unsigned int index = 0; index != 2; ++index)
            {
                if (*fields[index] == 15) { return ""; }
                if (*fields[index] == 13)
                {
                    if (pos == size) { return ""; }
                    *fields[index] = data[pos++] + 13;
                }
                else if (*fields[index] == 14)
                {
                    if (size - pos < 2) { return ""; }
                    *fields[index] = ((unsigned long)data[pos] << 8) + data[pos + 1] + 269;
                    pos += 2;
                }
            }
            if (length > size - pos || option + delta > 65535) { return ""; }
            option += delta;
            unsigned long number = 0;
            if (length <= 4) { for (unsigned long index = 0; index != length; ++index) { number = (number << 8) | data[pos + index]; } }
            if (option == 3) { host = TranslatorTransportText(data + pos, length); }
            else if (option == 7) { port = number; }
            else if (option == 11) { if (!path.empty()) { path += '/'; } path += TranslatorTransportText(data + pos, length); }
            else if (option == 12) { content = number; }
            else if (option == 5) { none = number; }
            else if (option == 14) { age = number; }
            else if (option == 23 || option == 27) { more = more || (number & 8) != 0; blockNumber = number >> 4; }
            else
            {
                CGXByteBuffer bytes;
                bytes.Set(data + pos, length);
                std::ostringstream field;
                // Numeric attribute names in the reference are not valid XML; retain the number as an attribute value.
                field << "<Unknown Number=\"" << option << "\" Value=\"0x" << bytes.ToHexString(false) << "\" />\r\n";
                unknown += field.str();
            }
            pos += length;
        }
        if (!host.empty()) { result << "<Host Value=\"" << host << "\" />\r\n"; }
        if (port) { result << "<Port Value=\"" << port << "\" />\r\n"; }
        if (!path.empty()) { result << "<Path Value=\"" << path << "\" />\r\n"; }
        if (content) { result << "<ContentType Value=\"" << (content == 10001 ? "ApplicationOscore" : GXHelpers::IntToString(content)) << "\" />\r\n"; }
        if (none) { result << "<IfNoneMatch Value=\"" << (none == 10001 ? "ApplicationOscore" : GXHelpers::IntToString(none)) << "\" />\r\n"; }
        if (age) { result << "<MaxAge Value=\"" << age << "\" />\r\n"; }
        if (more) { result << "<MoreData BlockNumber=\"" << blockNumber << "\" />\r\n"; }
        result << unknown;
        return result.str();
    }
}

int CGXDLMSTranslator::MessageToXml(CGXByteBuffer& value, std::string& output)
{
    DLMS_INTERFACE_TYPE type;
    int ret = GetDlmsFraming(value, type);
    if (ret != 0) { return ret; }
    return MessageToXml(value, type, output);
}

int CGXDLMSTranslator::MessageToXml(CGXByteBuffer& value, DLMS_INTERFACE_TYPE type, std::string& output)
{
    if (type == DLMS_INTERFACE_TYPE_PDU) { return PduToXml(value, output); }
    if (type == DLMS_INTERFACE_TYPE_PRIME_DC_WRAPPER) { type = DLMS_INTERFACE_TYPE_WRAPPER; }
    if (type == DLMS_INTERFACE_TYPE_HDLC_WITH_MODE_E) { type = DLMS_INTERFACE_TYPE_HDLC; }
    unsigned long frameStart = value.GetPosition();
    int ret = 0;
    unsigned long target = 0, source = 0;
    unsigned char frame = 0;
    if (type == DLMS_INTERFACE_TYPE_WRAPPER) { ret = GetWrapperAddressInfo(value, target, source); }
    else if (type == DLMS_INTERFACE_TYPE_HDLC) { ret = GetHdlcAddressInfo(value, target, source, frame); }
    else { ret = GetAddressInfo(type, value, target, source); }
    if (ret != 0) { return ret; }
    CGXByteBuffer pdu;
    ret = GetPdu(value, type, pdu);
    if (ret == 0)
    {
        bool pending = m_PduFrames.GetSize() != 0;
        bool partial = false;
        bool fragment = false;
        if (m_CompletePdu)
        {
            m_PduFrames.Set(pdu.GetData(), pdu.GetSize());
            if (m_MultipleFrames)
            {
                partial = true;
            }
            else
            {
                pdu.Clear();
                pdu.Set(m_PduFrames.GetData(), m_PduFrames.GetSize());
                m_PduFrames.Clear();
            }
        }
        else if (pending || m_MultipleFrames)
        {
            fragment = true;
            if (m_MultipleFrames)
            {
                if (!pending) { m_PduFrames.SetUInt8(0); }
            }
            else { m_PduFrames.Clear(); }
        }
        std::string application;
        if (partial)
        {
            application.clear();
        }
        else if (fragment)
        {
            const char* fragmentTag = type == DLMS_INTERFACE_TYPE_COAP ? "Block" : "NextFrame";
            application = std::string("<") + fragmentTag + " Value=\"" + pdu.ToHexString(false) + "\" />\r\n";
        }
        else if (type == DLMS_INTERFACE_TYPE_HDLC && pdu.GetSize() == 0)
        {
            const char* command = frame == DLMS_COMMAND_SNRM ? "Snrm" :
                frame == DLMS_COMMAND_DISCONNECT_REQUEST ? "DisconnectRequest" :
                frame == DLMS_COMMAND_UA ? "Ua" : "ReceiverReady";
            application = std::string("<") + command + ">\r\n</" + command + ">\r\n";
            ret = 0;
        }
        else
        {
            ret = PduToXml(pdu, true, m_OmitXmlNameSpace, application);
            if (ret == 0 && type == DLMS_INTERFACE_TYPE_HDLC && frame == DLMS_COMMAND_UA)
            {
                application = "<Ua>\r\n" + application + "</Ua>\r\n";
            }
        }
        if (ret != 0) { return ret; }
        if (m_PduOnly)
        {
            output = application;
        }
        else
        {
            std::ostringstream text;
            const char* tag = type == DLMS_INTERFACE_TYPE_WRAPPER ? "WRAPPER" :
                type == DLMS_INTERFACE_TYPE_HDLC ? "HDLC" : type == DLMS_INTERFACE_TYPE_PLC ? "Plc" :
                type == DLMS_INTERFACE_TYPE_PLC_HDLC ? "PlcHdlc" : type == DLMS_INTERFACE_TYPE_COAP ? "CoAP" :
                type == DLMS_INTERFACE_TYPE_WIRED_MBUS ? "WiredMBus" : type == DLMS_INTERFACE_TYPE_SMS ? "SMS" : "WirelessMBus";
            text << '<' << tag << " len=\"";
            if (m_Hex) { text << std::uppercase << std::hex; }
            unsigned long length = type == DLMS_INTERFACE_TYPE_HDLC ? value.GetPosition() - frameStart : pdu.GetSize();
            if (type == DLMS_INTERFACE_TYPE_HDLC && pdu.GetSize() != 0 && length >= 3) { length -= 3; }
            text << length << "\" >\r\n";
            text << std::uppercase << std::hex;
            if (type == DLMS_INTERFACE_TYPE_COAP)
            {
                text << TranslatorCoapMetadata(value.GetData() + frameStart, value.GetPosition() - frameStart);
            }
            else
            {
                text << "<SourceAddress Value=\"" << source << "\" />\r\n";
                text << "<TargetAddress Value=\"" << target << "\" />\r\n";
            }
            if (type == DLMS_INTERFACE_TYPE_HDLC)
            {
                text << "<FrameType Value=\"" << (unsigned int)frame << "\" />\r\n";
            }
            if (type == DLMS_INTERFACE_TYPE_COAP)
            {
                text << "<PDU>\r\n" << application << "</PDU>\r\n";
            }
            else if (!partial)
            {
                if (fragment || (type == DLMS_INTERFACE_TYPE_HDLC && pdu.GetSize() == 0)) { text << application; }
                else { text << "<PDU>\r\n" << application << "</PDU>\r\n"; }
            }
            text << "</" << tag << ">\r\n";
            output = text.str();
        }
    }
    return ret;
}

int CGXDLMSTranslator::GetWrapperAddressInfo(CGXByteBuffer& value, unsigned long& target, unsigned long& source)
{
    unsigned long pos = value.GetPosition();
    if (value.Available() < 8 || value.GetData()[pos] != 0 || value.GetData()[pos + 1] != 1)
    {
        return DLMS_ERROR_CODE_INVALID_PARAMETER;
    }
    source = ((unsigned long)value.GetData()[pos + 2] << 8) | value.GetData()[pos + 3];
    target = ((unsigned long)value.GetData()[pos + 4] << 8) | value.GetData()[pos + 5];
    return 0;
}

int CGXDLMSTranslator::MessageToXml(CGXDLMSTranslatorMessage& message)
{
    bool pending = m_PduFrames.GetSize() != 0;
    DLMS_COMMAND pendingCommand = pending && m_CompletePdu ? (DLMS_COMMAND)m_PduFrames.GetData()[0] : DLMS_COMMAND_NONE;
    message.SetCommand(DLMS_COMMAND_NONE);
    message.SetSourceAddress(0);
    message.SetTargetAddress(0);
    message.SetMoreData(DLMS_DATA_REQUEST_TYPES_NONE);
    message.GetSystemTitle().Clear();
    message.SetComplete(false);
    CGXByteBuffer frame;
    frame.Set(message.GetMessage().GetData() + message.GetMessage().GetPosition(), message.GetMessage().Available());
    CGXByteBuffer pdu;
    int ret = GetPdu(frame, message.GetInterfaceType(), pdu);
    if (ret != 0)
    {
        message.SetError(ret);
        return ret;
    }
    message.SetComplete(true);
    message.SetMoreData(m_MultipleFrames ? DLMS_DATA_REQUEST_TYPES_FRAME : DLMS_DATA_REQUEST_TYPES_NONE);
    if (message.GetInterfaceType() != DLMS_INTERFACE_TYPE_PDU)
    {
        unsigned long target = 0, source = 0;
        ret = GetAddressInfo(message.GetInterfaceType(), message.GetMessage(), target, source);
        message.SetTargetAddress(target);
        message.SetSourceAddress(source);
        if (ret != 0) { message.SetError(ret); return ret; }
    }
    if (!m_MultipleFrames && pending)
    {
        message.SetCommand(m_CompletePdu ? pendingCommand : DLMS_COMMAND_NONE);
    }
    else if (!m_MultipleFrames && pdu.GetSize() != 0)
    {
        message.SetCommand((DLMS_COMMAND)pdu.GetData()[0]);
        unsigned long offset = 0;
        if (message.GetCommand() == DLMS_COMMAND_GENERAL_GLO_CIPHERING || message.GetCommand() == DLMS_COMMAND_GENERAL_DED_CIPHERING)
        {
            if (pdu.GetSize() >= 10 && pdu.GetData()[1] == 8) { offset = 2; }
        }
        else if (message.GetCommand() == DLMS_COMMAND_GENERAL_CIPHERING || message.GetCommand() == DLMS_COMMAND_GENERAL_SIGNING)
        {
            TranslatorGeneralPacket packet;
            if (packet.Parse(pdu)) { message.GetSystemTitle().Set(packet.originator.GetData(), packet.originator.GetSize()); }
        }
        if (offset != 0) { message.GetSystemTitle().Set(pdu.GetData() + offset, 8); }
        if (message.GetCommand() == DLMS_COMMAND_AARQ || message.GetCommand() == DLMS_COMMAND_AARE)
        {
            // ACSE carries the originator title in the calling/responding AP-title.
            CGXByteBuffer association;
            association.Set(pdu.GetData() + 1, pdu.GetSize() - 1);
            unsigned long length;
            if (GXHelpers::GetObjectCount(association, length) == 0 && length == association.Available())
            {
                while (association.Available() != 0)
                {
                    unsigned char tag;
                    if (association.GetUInt8(&tag) != 0 || GXHelpers::GetObjectCount(association, length) != 0 || length > association.Available()) { break; }
                    unsigned long end = association.GetPosition() + length;
                    if (tag == (message.GetCommand() == DLMS_COMMAND_AARQ ? 0xA6 : 0xA4))
                    {
                        unsigned char inner;
                        unsigned long count;
                        if (association.GetUInt8(&inner) == 0 && inner == 4 &&
                            GXHelpers::GetObjectCount(association, count) == 0 && count == 8 &&
                            association.GetPosition() + count == end)
                        {
                            message.GetSystemTitle().Set(association.GetData() + association.GetPosition(), count);
                        }
                        break;
                    }
                    association.SetPosition(end);
                }
            }
        }
    }
    else if (!m_MultipleFrames && pdu.GetSize() == 0 &&
        (message.GetInterfaceType() == DLMS_INTERFACE_TYPE_HDLC || message.GetInterfaceType() == DLMS_INTERFACE_TYPE_HDLC_WITH_MODE_E))
    {
        unsigned long target, source;
        unsigned char control;
        if (GetHdlcAddressInfo(message.GetMessage(), target, source, control) == 0) { message.SetCommand((DLMS_COMMAND)control); }
    }
    message.SetError(MessageToXml(message.GetMessage(), message.GetInterfaceType(), message.GetXml()));
    return message.GetError();
}

int CGXDLMSTranslator::GetHdlcAddressInfo(CGXByteBuffer& value, unsigned long& target, unsigned long& source, unsigned char& frame)
{
    unsigned long pos = value.GetPosition();
    if (value.Available() < 7 || value.GetData()[pos] != 0x7E)
    {
        return DLMS_ERROR_CODE_INVALID_PARAMETER;
    }
    value.SetPosition(pos + 3);
    int ret = CGXDLMS::GetHDLCAddress(value, target);
    if (ret == 0) { ret = CGXDLMS::GetHDLCAddress(value, source); }
    if (ret == 0) { ret = value.GetUInt8(&frame); }
    value.SetPosition(pos);
    return ret;
}

int CGXDLMSTranslator::GetAddressInfo(DLMS_INTERFACE_TYPE type, CGXByteBuffer& value, unsigned long& target, unsigned long& source)
{
    target = source = 0;
    if (type == DLMS_INTERFACE_TYPE_COAP) { return 0; }
    if (type == DLMS_INTERFACE_TYPE_SMS)
    {
        if (value.Available() < 2) { return DLMS_ERROR_CODE_FALSE; }
        target = value.GetData()[value.GetPosition()];
        source = value.GetData()[value.GetPosition() + 1];
        return 0;
    }
    if (type == DLMS_INTERFACE_TYPE_PRIME_DC_WRAPPER) { type = DLMS_INTERFACE_TYPE_WRAPPER; }
    if (type == DLMS_INTERFACE_TYPE_WRAPPER) { return GetWrapperAddressInfo(value, target, source); }
    if (type == DLMS_INTERFACE_TYPE_HDLC || type == DLMS_INTERFACE_TYPE_HDLC_WITH_MODE_E)
    {
        unsigned char frame;
        return GetHdlcAddressInfo(value, target, source, frame);
    }
    unsigned long start = value.GetPosition();
    if (type == DLMS_INTERFACE_TYPE_PLC)
    {
        if (value.Available() < 7) { return DLMS_ERROR_CODE_FALSE; }
        source = ((unsigned long)value.GetData()[start + 4] << 4) | (value.GetData()[start + 5] >> 4);
        target = ((unsigned long)(value.GetData()[start + 5] & 15) << 8) | value.GetData()[start + 6];
        return 0;
    }
    if (type == DLMS_INTERFACE_TYPE_PLC_HDLC)
    {
        if (value.Available() < 14) { return DLMS_ERROR_CODE_FALSE; }
        CGXByteBuffer inner;
        inner.Set(value.GetData() + start + 7, value.Available() - 7);
        unsigned char frame;
        return GetHdlcAddressInfo(inner, target, source, frame);
    }
    if (type == DLMS_INTERFACE_TYPE_WIRED_MBUS)
    {
        if (value.Available() < 9) { return DLMS_ERROR_CODE_FALSE; }
        bool primary = (value.GetData()[start + 4] & 0x40) != 0;
        target = value.GetData()[start + (primary ? 7 : 8)];
        source = value.GetData()[start + (primary ? 8 : 7)];
        return 0;
    }
    if (type == DLMS_INTERFACE_TYPE_WIRELESS_MBUS)
    {
        CGXDLMSSettings settings(true);
        CGXReplyData reply;
        int ret = CGXDLMS::GetMBusData(settings, value, reply);
        value.SetPosition(start);
        if (ret == 0)
        {
            target = settings.GetServerAddress();
            source = settings.GetClientAddress();
        }
        return ret;
    }
    return DLMS_ERROR_CODE_INVALID_PARAMETER;
}

int CGXDLMSTranslator::FindNextFrame(CGXByteBuffer& data, CGXByteBuffer& pdu)
{
    while (data.Available() != 0)
    {
        unsigned long pos = data.GetPosition();
        DLMS_INTERFACE_TYPE type;
        if (GetDlmsFraming(data, type) == 0)
        {
            CGXByteBuffer candidate;
            int ret = GetPdu(data, candidate);
            data.SetPosition(pos);
            if (ret == 0)
            {
                pdu.Clear();
                return pdu.Set(&candidate);
            }
            if (ret == DLMS_ERROR_CODE_FALSE) { return ret; }
        }
        data.SetPosition(pos + 1);
    }
    return DLMS_ERROR_CODE_FALSE;
}

int CGXDLMSTranslator::FindNextFrame(CGXDLMSTranslatorMessage& message, CGXByteBuffer& pdu,
    unsigned long clientAddress, unsigned long serverAddress)
{
    while (message.GetMessage().Available() != 0)
    {
        unsigned long start = message.GetMessage().GetPosition();
        CGXByteBuffer candidate;
        int ret = GetPdu(message.GetMessage(), message.GetInterfaceType(), candidate);
        message.GetMessage().SetPosition(start);
        if (ret == 0)
        {
            unsigned long target = 0, source = 0;
            ret = GetAddressInfo(message.GetInterfaceType(), message.GetMessage(), target, source);
            if (ret == 0 && (clientAddress == 0 || clientAddress == source || clientAddress == target) &&
                (serverAddress == 0 || serverAddress == source || serverAddress == target))
            {
                message.SetSourceAddress(source);
                message.SetTargetAddress(target);
                message.SetCommand(candidate.GetSize() == 0 ? DLMS_COMMAND_NONE : (DLMS_COMMAND)candidate.GetData()[0]);
                message.SetMoreData(m_MultipleFrames ? DLMS_DATA_REQUEST_TYPES_FRAME : DLMS_DATA_REQUEST_TYPES_NONE);
                message.SetComplete(true);
                message.SetError(0);
                pdu.Clear();
                return pdu.Set(candidate.GetData(), candidate.GetSize());
            }
        }
        if (ret == DLMS_ERROR_CODE_FALSE)
        {
            message.SetComplete(false);
            message.SetError(ret);
            return ret;
        }
        message.GetMessage().SetPosition(start + 1);
    }
    message.SetComplete(false);
    message.SetError(DLMS_ERROR_CODE_FALSE);
    return message.GetError();
}

DLMS_TRANSLATOR_OUTPUT_TYPE CGXDLMSTranslator::GetOutputType()
{
    return m_OutputType;
}

unsigned long CGXDLMSTranslator::GetInvocationCounter()
{
    return GetFrameCounter();
}

void CGXDLMSTranslator::SetInvocationCounter(unsigned long value)
{
    SetFrameCounter(value);
}

void CGXDLMSTranslator::Clear()
{
    m_PduFrames.Clear();
    m_MultipleFrames = false;
    m_SAck = m_RAck = 0;
    sending = false;
    m_SSendSequence = m_SReceiveSequence = 0;
    m_RSendSequence = m_RReceiveSequence = 0;
}

int CGXDLMSTranslator::ValueToXml(CGXDLMSVariant& value, std::string& xml)
{
    CGXByteBuffer encoded;
    CGXDLMSSettings settings(false);
    int ret = GXHelpers::SetData(&settings, encoded, value.vt, value);
    if (ret == 0)
    {
        CGXDLMSTranslator translator;
        ret = translator.DataToXml(encoded, xml);
    }
    return ret;
}

int CGXDLMSTranslator::XmlToValue(const std::string& xml, CGXDLMSVariant& value)
{
    CGXDLMSTranslator translator;
    CGXByteBuffer encoded;
    int ret = translator.XmlToData(xml, encoded);
    if (ret == 0)
    {
        CGXDataInfo info;
        CGXDLMSSettings settings(false);
        CGXDLMSVariant decoded;
        ret = GXHelpers::GetData(&settings, encoded, info, decoded);
        if (ret == 0 && !info.IsComplete()) { ret = DLMS_ERROR_CODE_FALSE; }
        if (ret == 0) { value = decoded; }
    }
    return ret;
}

int CGXDLMSTranslator::GetLogicalAndPhysicalAddress(unsigned long value, unsigned long& logical, unsigned long& physical)
{
    if (value > 0xFFFFFFF) { return DLMS_ERROR_CODE_INVALID_PARAMETER; }
    if (value < 0x4000)
    {
        logical = value >> 7;
        physical = value & 0x7F;
    }
    else
    {
        logical = value >> 14;
        physical = value & 0x3FFF;
    }
    return 0;
}

CGXDLMSTranslator::CGXDLMSTranslator(DLMS_TRANSLATOR_OUTPUT_TYPE type)
{
    m_Security = DLMS_SECURITY_NONE;
    m_FrameCounter = 0;
    m_Encrypt = false;
    m_OutputType = type;
    GetTags(type, m_Tags, m_TagsByName);
    m_SAck = m_RAck = 0;
    sending = false;
    m_SSendSequence = 0;
    m_SReceiveSequence = 0;
    m_RSendSequence = 0;
    m_RReceiveSequence = 0;
    m_Comments = false;
    m_PduOnly = false;
    m_CompletePdu = false;
    m_Hex = false;
    m_ShowStringAsHex = false;
    m_OmitXmlDeclaration = false;
    m_OmitXmlNameSpace = false;
    m_MultipleFrames = false;
    if (type == DLMS_TRANSLATOR_OUTPUT_TYPE_SIMPLE_XML)
    {
        m_Hex = true;
    }
}


bool CGXDLMSTranslator::GetComments()
{
    return m_Comments;
}

void CGXDLMSTranslator::SetComments(bool value)
{
    m_Comments = value;
}

bool CGXDLMSTranslator::GetPduOnly()
{
    return m_PduOnly;
}

void CGXDLMSTranslator::SetPduOnly(bool value)
{
    m_PduOnly = value;
}

bool CGXDLMSTranslator::GetCompletePdu()
{
    return m_CompletePdu;
}

void CGXDLMSTranslator::SetCompletePdu(bool value)
{
    m_CompletePdu = value;
}

bool CGXDLMSTranslator::GetHex()
{
    return m_Hex;
}

void CGXDLMSTranslator::SetHex(bool value)
{
    m_Hex = value;
}

bool CGXDLMSTranslator::GetShowStringAsHex()
{
    return m_ShowStringAsHex;
}

void CGXDLMSTranslator::SetShowStringAsHex(bool value)
{
    m_ShowStringAsHex = value;
}

bool CGXDLMSTranslator::GetOmitXmlDeclaration()
{
    return m_OmitXmlDeclaration;
}

void CGXDLMSTranslator::SetOmitXmlDeclaration(bool value)
{
    m_OmitXmlDeclaration = value;
}

bool CGXDLMSTranslator::GetOmitXmlNameSpace()
{
    return m_OmitXmlNameSpace;
}

void CGXDLMSTranslator::SetOmitXmlNameSpace(bool value)
{
    m_OmitXmlNameSpace = value;
}

DLMS_SECURITY CGXDLMSTranslator::GetSecurity()
{
    return m_Security;
}

void CGXDLMSTranslator::SetSecurity(DLMS_SECURITY value)
{
    m_Security = value;
}

CGXByteBuffer& CGXDLMSTranslator::GetSystemTitle()
{
    return m_SystemTitle;
}

void CGXDLMSTranslator::SetSystemTitle(CGXByteBuffer& value)
{
    m_SystemTitle.Clear();
    m_SystemTitle.Set(value.GetData() + value.GetPosition(), value.GetSize() - value.GetPosition());
}

CGXByteBuffer& CGXDLMSTranslator::GetBlockCipherKey()
{
    return m_BlockCipherKey;
}

void CGXDLMSTranslator::SetBlockCipherKey(CGXByteBuffer& value)
{
    m_BlockCipherKey.Clear();
    m_BlockCipherKey.Set(value.GetData() + value.GetPosition(), value.GetSize() - value.GetPosition());
}

CGXByteBuffer& CGXDLMSTranslator::GetAuthenticationKey()
{
    return m_AuthenticationKey;
}

void CGXDLMSTranslator::SetAuthenticationKey(CGXByteBuffer& value)
{
    m_AuthenticationKey.Clear();
    m_AuthenticationKey.Set(value.GetData() + value.GetPosition(), value.GetSize() - value.GetPosition());
}

unsigned long CGXDLMSTranslator::GetFrameCounter()
{
    return m_FrameCounter;
}

void CGXDLMSTranslator::SetFrameCounter(unsigned long value)
{
    m_FrameCounter = value;
}

void CGXDLMSTranslator::GetCiphering(CGXDLMSSettings& settings, bool force)
{
    if (force || m_Security != DLMS_SECURITY_NONE)
    {
        CGXCipher* c = settings.GetCipher();
        c->SetSecuritySuite(m_BlockCipherKey.GetSize() == 32 || m_AuthenticationKey.GetSize() == 32 ?
            DLMS_SECURITY_SUITE_V2 : DLMS_SECURITY_SUITE_V0);
        c->SetSecurity(m_Security);
        c->SetSystemTitle(m_SystemTitle);
        c->SetBlockCipherKey(m_BlockCipherKey);
        c->SetAuthenticationKey(m_AuthenticationKey);
        c->SetFrameCounter(m_FrameCounter);
        c->SetDedicatedKey(m_DedicatedKey);
        settings.SetSourceSystemTitle(m_ServerSystemTitle);
    }
    else
    {
        settings.SetCipher(NULL);
    }
}

int CGXDLMSTranslator::PduToXml(CGXByteBuffer& value, bool omitDeclaration, bool omitNameSpace, std::string& output)
{
    CGXDLMSTranslatorStructure xml(m_OutputType, m_OmitXmlNameSpace, m_Hex, m_ShowStringAsHex, m_Comments, m_Tags);
    return PduToXml(&xml, value, omitDeclaration, omitNameSpace, true, output);
}

int GetUa(CGXByteBuffer& data, CGXDLMSTranslatorStructure* xml)
{
    unsigned char ch, id, len;
    unsigned short ui;
    unsigned long ul;
    int ret;
    // Skip FromatID
    if ((ret = data.GetUInt8(&ch)) != 0)
    {
        return ret;
    }
    // Skip Group ID.
    if ((ret = data.GetUInt8(&ch)) != 0)
    {
        return ret;
    }
    // Skip Group len
    if ((ret = data.GetUInt8(&ch)) != 0)
    {
        return ret;
    }
    CGXDLMSVariant value;
    while (data.GetPosition() < data.GetSize())
    {
        if ((ret = data.GetUInt8(&id)) != 0)
        {
            return ret;
        }
        if ((ret = data.GetUInt8(&len)) != 0)
        {
            return ret;
        }
        switch (len)
        {
        case 1:
            if ((ret = data.GetUInt8(&ch)) != 0)
            {
                return ret;
            }
            value = ch;
            break;
        case 2:
            if ((ret = data.GetUInt16(&ui)) != 0)
            {
                return ret;
            }
            value = ui;
            break;
        case 4:
            if ((ret = data.GetUInt32(&ul)) != 0)
            {
                return ret;
            }
            value = ul;
            break;
        default:
            return DLMS_ERROR_CODE_INVALID_PARAMETER;
        }
        // RX / TX are delivered from the partner's point of view =>
        // reversed to ours
        switch (id)
        {
        case HDLC_INFO_MAX_INFO_TX:
            xml->AppendLine("<MaxInfoTX Value=\"" + value.ToString() + "\" />");
            break;
        case HDLC_INFO_MAX_INFO_RX:
            xml->AppendLine("<MaxInfoRX Value=\"" + value.ToString() + "\" />");
            break;
        case HDLC_INFO_WINDOW_SIZE_TX:
            xml->AppendLine("<WindowSizeTX Value=\"" + value.ToString() + "\" />");
            break;
        case HDLC_INFO_WINDOW_SIZE_RX:
            xml->AppendLine("<WindowSizeRX Value=\"" + value.ToString() + "\" />");
            break;
        default:
            ret = DLMS_ERROR_CODE_INVALID_PARAMETER;
            break;
        }
    }
    return ret;
}

bool IsCiphered(unsigned char cmd)
{
    switch (cmd)
    {
    case DLMS_COMMAND_GLO_INITIATE_REQUEST:
    case DLMS_COMMAND_GLO_INITIATE_RESPONSE:
    case DLMS_COMMAND_DED_INITIATE_REQUEST:
    case DLMS_COMMAND_DED_INITIATE_RESPONSE:
    case DLMS_COMMAND_GLO_READ_REQUEST:
    case DLMS_COMMAND_GLO_WRITE_REQUEST:
    case DLMS_COMMAND_GLO_GET_REQUEST:
    case DLMS_COMMAND_GLO_SET_REQUEST:
    case DLMS_COMMAND_GLO_READ_RESPONSE:
    case DLMS_COMMAND_GLO_WRITE_RESPONSE:
    case DLMS_COMMAND_GLO_GET_RESPONSE:
    case DLMS_COMMAND_GLO_SET_RESPONSE:
    case DLMS_COMMAND_GLO_METHOD_REQUEST:
    case DLMS_COMMAND_GLO_METHOD_RESPONSE:
    case DLMS_COMMAND_DED_GET_REQUEST:
    case DLMS_COMMAND_DED_SET_REQUEST:
    case DLMS_COMMAND_DED_READ_RESPONSE:
    case DLMS_COMMAND_DED_GET_RESPONSE:
    case DLMS_COMMAND_DED_SET_RESPONSE:
    case DLMS_COMMAND_DED_METHOD_REQUEST:
    case DLMS_COMMAND_DED_METHOD_RESPONSE:
    case DLMS_COMMAND_GENERAL_GLO_CIPHERING:
    case DLMS_COMMAND_GENERAL_DED_CIPHERING:
    case DLMS_COMMAND_GENERAL_CIPHERING:
        return true;
    default:
        return false;
    }
}

int CGXDLMSTranslator::PduToXml(CGXDLMSTranslatorStructure* xml, CGXByteBuffer& value, bool omitDeclaration, bool omitNameSpace, bool allowUnknownCommand, std::string& output, CGXDLMSTranslatorContext* context)
{
    int ret;
    std::string str;
    CGXReplyData data;
    unsigned char cmd, ch;
    unsigned long len;
    CGXDLMSSettings settings(true);
    CGXCipher cipher(m_SystemTitle);
    settings.SetCipher(&cipher);
    output.clear();
    if ((ret = value.GetUInt8(&cmd)) != 0)
    {
        return ret;
    }
    if (context == NULL)
    {
        GetCiphering(settings, IsCiphered(cmd));
    }
    else
    {
        settings.SetCipher(&context->Cipher);
        settings.SetSourceSystemTitle(context->ServerSystemTitle);
        settings.SetUseUtc2NormalTime(context->UseUtc2NormalTime);
        if (context->UseGeneralProtection)
        {
            settings.SetProposedConformance(DLMS_CONFORMANCE_GENERAL_PROTECTION);
            settings.SetNegotiatedConformance(DLMS_CONFORMANCE_GENERAL_PROTECTION);
        }
    }
    CGXByteBuffer tmp;
    switch (cmd)
    {
    case DLMS_COMMAND_AARQ:
    case DLMS_COMMAND_AARE:
        ret = AssociationPduToXml(cmd, value, context, xml);
        if (ret != 0) { return ret; }
        break;
    case DLMS_COMMAND_INITIATE_REQUEST:
        value.SetPosition(0);
        CGXAPDU::ParseInitiate(true, settings, settings.GetCipher(), value, xml);
        break;
    case DLMS_COMMAND_INITIATE_RESPONSE:
    {
        value.SetPosition(0);
        CGXDLMSSettings s(false);
        s.SetCipher(&cipher);
        GetCiphering(s, false);
        CGXAPDU::ParseInitiate(true, s, s.GetCipher(), value,
            xml);
    }
    break;
    case 0x81://Ua
        value.SetPosition(0);
        GetUa(value, xml);
        break;
    case DLMS_COMMAND_GET_REQUEST:
        CGXDLMSLNCommandHandler::HandleGetRequest(settings, NULL, value, NULL, xml, DLMS_COMMAND_NONE);
        break;
    case DLMS_COMMAND_READ_REQUEST:
        CGXDLMSSNCommandHandler::HandleReadRequest(settings, NULL, value, NULL, xml, DLMS_COMMAND_NONE);
        break;
    case DLMS_COMMAND_METHOD_REQUEST:
    case DLMS_COMMAND_SET_REQUEST:
    case DLMS_COMMAND_ACCESS_REQUEST:
    case DLMS_COMMAND_ACCESS_RESPONSE:
    case DLMS_COMMAND_EVENT_NOTIFICATION:
    case DLMS_COMMAND_DATA_NOTIFICATION_CONFIRM:
    case DLMS_COMMAND_SET_RESPONSE:
    case DLMS_COMMAND_METHOD_RESPONSE:
    {
        TranslatorApplicationDecoder decoder(settings, *xml, value);
        ret = decoder.Decode(cmd);
        if (ret != 0) { return ret; }
    }
        break;
    case DLMS_COMMAND_WRITE_REQUEST:
        CGXDLMSSNCommandHandler::HandleWriteRequest(settings, NULL, value, NULL, xml, DLMS_COMMAND_NONE);
        break;
    case DLMS_COMMAND_DATA_NOTIFICATION:
        data.SetXml(xml);
        data.SetData(value);
        value.SetPosition(0);
        CGXDLMS::GetPdu(settings, data);
        break;
    case DLMS_COMMAND_INFORMATION_REPORT:
        data.SetXml(xml);
        data.SetData(value);
        ret = CGXDLMSSNCommandHandler::HandleInformationReport(settings, data);
        break;
    case DLMS_COMMAND_READ_RESPONSE:
    case DLMS_COMMAND_GENERAL_BLOCK_TRANSFER:
        data.SetXml(xml);
        data.SetData(value);
        value.SetPosition(0);
        CGXDLMS::GetPdu(settings, data);
        break;
    case DLMS_COMMAND_WRITE_RESPONSE:
    {
        unsigned long count;
        if ((ret = GXHelpers::GetObjectCount(value, count)) != 0 || count > value.Available()) { return ret == 0 ? DLMS_ERROR_CODE_FALSE : ret; }
        xml->IntegerToHex(count, 2, str);
        xml->AppendStartTag(cmd, "Qty", str);
        for (unsigned long pos = 0; pos < count; ++pos)
        {
            unsigned char choice;
            if ((ret = value.GetUInt8(&choice)) != 0) { return ret; }
            if (choice == 0) { xml->AppendEmptyTag("Ok"); }
            else if (choice == 1)
            {
                unsigned char status;
                if ((ret = value.GetUInt8(&status)) != 0 || (ret = ErrorCodeToString(m_OutputType, (DLMS_ERROR_CODE)status, str)) != 0) { return ret; }
                xml->AppendLine(m_OutputType == DLMS_TRANSLATOR_OUTPUT_TYPE_SIMPLE_XML ?
                    DLMS_TRANSLATOR_TAGS_DATA_ACCESS_ERROR : DLMS_TRANSLATOR_TAGS_DATA_ACCESS_RESULT, "", str);
            }
            else { return DLMS_ERROR_CODE_INVALID_PARAMETER; }
        }
        xml->AppendEndTag(cmd);
    }
        break;
    case DLMS_COMMAND_GET_RESPONSE:
        if (value.Available() >= 2 && value.GetData()[value.GetPosition()] == DLMS_GET_COMMAND_TYPE_NEXT_DATA_BLOCK)
        {
            TranslatorApplicationDecoder decoder(settings, *xml, value);
            if ((ret = decoder.Decode(cmd)) != 0) { return ret; }
        }
        else if (value.Available() >= 3 && value.GetData()[value.GetPosition()] == DLMS_GET_COMMAND_TYPE_WITH_LIST)
        {
            unsigned char subtype, invoke;
            unsigned long count;
            value.GetUInt8(&subtype);
            value.GetUInt8(&invoke);
            if ((ret = GXHelpers::GetObjectCount(value, count)) != 0 || count > value.Available())
            {
                return ret == 0 ? DLMS_ERROR_CODE_INVALID_PARAMETER : ret;
            }
            xml->AppendStartTag(cmd);
            xml->AppendStartTag(cmd, subtype);
            xml->IntegerToHex((long)invoke, 2, str);
            xml->AppendLine(DLMS_TRANSLATOR_TAGS_INVOKE_ID, "", str);
            xml->IntegerToHex(count, 2, str);
            xml->AppendStartTag(DLMS_TRANSLATOR_TAGS_RESULT, "Qty", str);
            for (unsigned long pos = 0; pos < count; ++pos)
            {
                unsigned char choice;
                if ((ret = value.GetUInt8(&choice)) != 0) { return ret; }
                if (choice == 0)
                {
                    CGXDataInfo info;
                    CGXDLMSVariant decoded;
                    info.SetXml(xml);
                    xml->AppendStartTag(DLMS_TRANSLATOR_TAGS_DATA);
                    ret = GXHelpers::GetData(&settings, value, info, decoded);
                    if (ret != 0 || !info.IsComplete()) { return ret == 0 ? DLMS_ERROR_CODE_FALSE : ret; }
                    xml->AppendEndTag(DLMS_TRANSLATOR_TAGS_DATA);
                }
                else if (choice == 1)
                {
                    unsigned char error;
                    if ((ret = value.GetUInt8(&error)) != 0 ||
                        (ret = ErrorCodeToString(m_OutputType, (DLMS_ERROR_CODE)error, str)) != 0) { return ret; }
                    xml->AppendLine(m_OutputType == DLMS_TRANSLATOR_OUTPUT_TYPE_SIMPLE_XML ?
                        DLMS_TRANSLATOR_TAGS_DATA_ACCESS_ERROR : DLMS_TRANSLATOR_TAGS_DATA_ACCESS_RESULT, "", str);
                }
                else { return DLMS_ERROR_CODE_INVALID_PARAMETER; }
            }
            xml->AppendEndTag(DLMS_TRANSLATOR_TAGS_RESULT);
            xml->AppendEndTag((unsigned long)cmd, (unsigned long)subtype);
            xml->AppendEndTag(cmd);
        }
        else
        {
            data.SetXml(xml);
            data.SetData(value);
            value.SetPosition(0);
            ret = CGXDLMS::GetPdu(settings, data);
        }
        break;
    case DLMS_COMMAND_GENERAL_CIPHERING:
    case 0xDF:
        value.SetPosition(value.GetPosition() - 1);
        ret = GeneralPduToXml(value, context, xml);
        if (ret != 0) { return ret; }
        break;
    case DLMS_COMMAND_RELEASE_REQUEST:
        xml->AppendStartTag(cmd);
        value.GetUInt8(&ch);
        // Len.
        if (value.Available() != 0)
        {
            // BerType
            if ((ret = value.GetUInt8(&ch)) != 0)
            {
                return ret;
            }
            // Len.
            if ((ret = value.GetUInt8(&ch)) != 0)
            {
                return ret;
            }
            if ((ret = value.GetUInt8(&ch)) != 0)
            {
                return ret;
            }
            if (xml->GetOutputType() == DLMS_TRANSLATOR_OUTPUT_TYPE_SIMPLE_XML)
            {
                str = CTranslatorSimpleTags::ReleaseRequestReasonToString((DLMS_RELEASE_REQUEST_REASON)ch);
            }
            else
            {
                str = CTranslatorStandardTags::ReleaseRequestReasonToString((DLMS_RELEASE_REQUEST_REASON)ch);
            }
            xml->AppendLine(DLMS_TRANSLATOR_TAGS_REASON, "Value", str);
            if (value.Available() != 0)
            {
                DLMS_ASSOCIATION_RESULT result;
                DLMS_SOURCE_DIAGNOSTIC diagnostic;
                ret = CGXAPDU::ParsePDU2(settings, settings.GetCipher(), value, result, diagnostic, xml);
            }
        }
        xml->AppendEndTag(cmd);
        break;
    case DLMS_COMMAND_RELEASE_RESPONSE:
        xml->AppendStartTag(cmd);
        if ((ret = value.GetUInt8(&ch)) != 0)
        {
            return ret;
        }
        if (ch != 0)
        {
            //BerType
            if ((ret = value.GetUInt8(&ch)) != 0)
            {
                return ret;
            }
            //Len.
            if ((ret = value.GetUInt8(&ch)) != 0)
            {
                return ret;
            }

            if ((ret = value.GetUInt8(&ch)) != 0)
            {
                return ret;
            }
            if (xml->GetOutputType() == DLMS_TRANSLATOR_OUTPUT_TYPE_SIMPLE_XML)
            {
                str = CTranslatorSimpleTags::ReleaseResponseReasonToString((DLMS_RELEASE_RESPONSE_REASON)ch);
            }
            else
            {
                str = CTranslatorStandardTags::ReleaseResponseReasonToString((DLMS_RELEASE_RESPONSE_REASON)ch);
            }
            xml->AppendLine(DLMS_TRANSLATOR_TAGS_REASON, "Value", str);
            if (value.Available() != 0)
            {
                DLMS_ASSOCIATION_RESULT result;
                DLMS_SOURCE_DIAGNOSTIC diagnostic;
                ret = CGXAPDU::ParsePDU2(settings, settings.GetCipher(), value, result, diagnostic, xml);
            }
        }
        xml->AppendEndTag(cmd);
        break;
    case DLMS_COMMAND_GLO_READ_REQUEST:
    case DLMS_COMMAND_GLO_WRITE_REQUEST:
    case DLMS_COMMAND_GLO_GET_REQUEST:
    case DLMS_COMMAND_GLO_SET_REQUEST:
    case DLMS_COMMAND_GLO_READ_RESPONSE:
    case DLMS_COMMAND_GLO_WRITE_RESPONSE:
    case DLMS_COMMAND_GLO_GET_RESPONSE:
    case DLMS_COMMAND_GLO_SET_RESPONSE:
    case DLMS_COMMAND_GLO_METHOD_REQUEST:
    case DLMS_COMMAND_GLO_METHOD_RESPONSE:
    case DLMS_COMMAND_DED_GET_REQUEST:
    case DLMS_COMMAND_DED_SET_REQUEST:
    case DLMS_COMMAND_DED_GET_RESPONSE:
    case DLMS_COMMAND_DED_SET_RESPONSE:
    case DLMS_COMMAND_DED_METHOD_REQUEST:
    case DLMS_COMMAND_DED_METHOD_RESPONSE:
    case DLMS_COMMAND_GLO_CONFIRMED_SERVICE_ERROR:
    case DLMS_COMMAND_DED_CONFIRMED_SERVICE_ERROR:
    case DLMS_COMMAND_GLO_INITIATE_REQUEST:
    case DLMS_COMMAND_GLO_INITIATE_RESPONSE:
    case DLMS_COMMAND_DED_INITIATE_REQUEST:
    case DLMS_COMMAND_DED_INITIATE_RESPONSE:
        if (settings.GetCipher() != NULL && m_Comments)
        {
            CGXByteBuffer packet, decrypted;
            packet.Set(value.GetData() + value.GetPosition() - 1, value.Available() + 1);
            CGXDLMSTranslatorContext local(*settings.GetCipher());
            local.ServerSystemTitle.Set(settings.GetSourceSystemTitle().GetData(), settings.GetSourceSystemTitle().GetSize());
            CGXDLMSTranslatorContext& securityContext = context == NULL ? local : *context;
            if (DecryptPdu(packet, securityContext, decrypted) == 0)
            {
                xml->StartComment("Decrypt data: " + decrypted.ToHexString());
                PduToXml(xml, decrypted, omitDeclaration, omitNameSpace, false, output, context);
                xml->EndComment();
            }
        }
        unsigned long cnt;
        if ((ret = GXHelpers::GetObjectCount(value, cnt)) != 0)
        {
            return ret;
        }
        if (cnt != value.GetSize() - value.GetPosition())
        {
            std::string tmp = "Invalid length: ";
            tmp.append(GXHelpers::IntToString(cnt));
            tmp.append(". It should be: ");
            tmp.append(GXHelpers::IntToString(value.Available()));
            xml->AppendComment(tmp);
        }
        str = value.ToHexString(value.GetPosition(), value.Available(), false);
        xml->AppendLine(cmd, "", str);
        break;
    case DLMS_COMMAND_GENERAL_GLO_CIPHERING:
    case DLMS_COMMAND_GENERAL_DED_CIPHERING:
        if (settings.GetCipher() != NULL && m_Comments)
        {
            CGXByteBuffer packet, decrypted;
            packet.Set(value.GetData() + value.GetPosition() - 1, value.Available() + 1);
            CGXDLMSTranslatorContext local(*settings.GetCipher());
            local.ServerSystemTitle.Set(settings.GetSourceSystemTitle().GetData(), settings.GetSourceSystemTitle().GetSize());
            CGXDLMSTranslatorContext& securityContext = context == NULL ? local : *context;
            if (DecryptPdu(packet, securityContext, decrypted) == 0)
            {
                xml->StartComment("Decrypt data: " + decrypted.ToHexString());
                PduToXml(xml, decrypted, omitDeclaration, omitNameSpace, false, output, context);
                xml->EndComment();
            }
        }        if ((ret = GXHelpers::GetObjectCount(value, len)) != 0)
        {
            return ret;
        }
        tmp.Clear();
        tmp.Set(&value, value.GetPosition(), len);
        xml->AppendStartTag(cmd);
        str = tmp.ToHexString(0, len, false);
        xml->AppendLine(DLMS_TRANSLATOR_TAGS_SYSTEM_TITLE, "", str);
        if ((ret = GXHelpers::GetObjectCount(value, len)) != 0)
        {
            return ret;
        }
        tmp.Clear();
        tmp.Set(&value, value.GetPosition(), len);
        str = tmp.ToHexString(false);
        xml->AppendLine(DLMS_TRANSLATOR_TAGS_CIPHERED_SERVICE, "", str);
        xml->AppendEndTag(cmd);
        break;
    case DLMS_COMMAND_CONFIRMED_SERVICE_ERROR:
        data.SetXml(xml);
        data.SetData(value);
        ret = CGXDLMS::HandleConfirmedServiceError(data);
        break;
    case DLMS_COMMAND_GATEWAY_REQUEST:
    case DLMS_COMMAND_GATEWAY_RESPONSE:
    {
        data.SetXml(xml);
        data.SetData(value);
        //Get Network ID.
        unsigned char id;
        if ((ret = value.GetUInt8(&id)) != 0)
        {
            return ret;
        }
        //Get Physical device address.
        if ((ret = GXHelpers::GetObjectCount(value, len)) != 0)
        {
            return ret;
        }
        tmp.Clear();
        tmp.Set(&value, value.GetPosition(), len);
        xml->AppendStartTag((DLMS_COMMAND)cmd);
        xml->IntegerToHex((long)id, 2, str);
        xml->AppendLine(DLMS_TRANSLATOR_TAGS_NETWORK_ID, "", str);
        str = tmp.ToHexString(0, len, false);
        xml->AppendLine(DLMS_TRANSLATOR_TAGS_PHYSICAL_DEVICE_ADDRESS, "", str);
        CGXByteBuffer bb;
        bb.Set(value.GetData() + value.GetPosition(), value.Available());
        ret = PduToXml(xml, bb, omitDeclaration, omitNameSpace, allowUnknownCommand, output, context);
        if (ret != 0) { return ret; }
        value.SetPosition(value.GetSize());
        xml->AppendEndTag(cmd);
    }
    break;
    case DLMS_COMMAND_EXCEPTION_RESPONSE:
    {
        unsigned char state, service;
        if ((ret = value.GetUInt8(&state)) != 0 || (ret = value.GetUInt8(&service)) != 0) { return ret; }
        xml->AppendStartTag(cmd);
        str = m_OutputType == DLMS_TRANSLATOR_OUTPUT_TYPE_SIMPLE_XML ?
            CTranslatorSimpleTags::StateErrorToString((DLMS_EXCEPTION_STATE_ERROR)state) :
            CTranslatorStandardTags::StateErrorToString((DLMS_EXCEPTION_STATE_ERROR)state);
        xml->AppendLine(DLMS_TRANSLATOR_TAGS_STATE_ERROR, "", str);
        str = m_OutputType == DLMS_TRANSLATOR_OUTPUT_TYPE_SIMPLE_XML ?
            CTranslatorSimpleTags::ExceptionServiceErrorToString((DLMS_EXCEPTION_SERVICE_ERROR)service) :
            CTranslatorStandardTags::ExceptionServiceErrorToString((DLMS_EXCEPTION_SERVICE_ERROR)service);
        xml->AppendLine(DLMS_TRANSLATOR_TAGS_SERVICE_ERROR, "", str);
        if (service == DLMS_EXCEPTION_SERVICE_ERROR_INVOCATION_COUNTER_ERROR && value.Available() != 0)
        {
            unsigned long counter;
            if ((ret = value.GetUInt32(&counter)) != 0) { return ret; }
            xml->IntegerToHex(counter, 8, str);
            xml->AppendLine(DLMS_TRANSLATOR_TAGS_INVOCATION_COUNTER, "", str);
        }
        xml->AppendEndTag(cmd);
    }
        break;
    default:
        if (!allowUnknownCommand)
        {
            return DLMS_ERROR_CODE_INVALID_COMMAND;
        }
        value.SetPosition(value.GetPosition() - 1);
        str = value.ToHexString(value.GetPosition(), value.Available(), false);
        xml->AppendLine(DLMS_TRANSLATOR_TAGS_RAW_DATA, "", str);
        break;
    }
    if (m_OutputType == DLMS_TRANSLATOR_OUTPUT_TYPE_STANDARD_XML)
    {
        std::ostringstream sb;
        if (!omitDeclaration)
        {
            sb << "<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n";
        }
        if (!omitNameSpace)
        {
            if (cmd != DLMS_COMMAND_AARE && cmd != DLMS_COMMAND_AARQ)
            {
                sb << "<x:xDLMS-APDU xmlns:x=\"http://www.dlms.com/COSEMpdu\">\r\n";
            }
            else
            {
                sb << "<x:aCSE-APDU xmlns:x=\"http://www.dlms.com/COSEMpdu\">\r\n";
            }
        }
        sb << xml->ToString();
        //    sb << "\r\n";
        if (!omitNameSpace)
        {
            if (cmd != DLMS_COMMAND_AARE && cmd != DLMS_COMMAND_AARQ)
            {
                sb << "</x:xDLMS-APDU>\r\n";
            }
            else
            {
                sb << "</x:aCSE-APDU>\r\n";
            }
        }
        output = sb.str();
        return 0;
    }
    output = xml->ToString();
    return 0;
}

DLMS_ERROR_CODE CGXDLMSTranslator::ValueOfErrorCode(DLMS_TRANSLATOR_OUTPUT_TYPE type, std::string& value)
{
    if (type == DLMS_TRANSLATOR_OUTPUT_TYPE_STANDARD_XML)
    {
        return CTranslatorStandardTags::ValueOfErrorCode(value);
    }
    else
    {
        return CTranslatorSimpleTags::ValueOfErrorCode(value);
    }
}

int CGXDLMSTranslator::ErrorCodeToString(DLMS_TRANSLATOR_OUTPUT_TYPE type, DLMS_ERROR_CODE value, std::string& result)
{
    if (type == DLMS_TRANSLATOR_OUTPUT_TYPE_STANDARD_XML)
    {
        return CTranslatorStandardTags::ErrorCodeToString(value, result);
    }
    else
    {
        return CTranslatorSimpleTags::ErrorCodeToString(value, result);
    }
}

int CGXDLMSTranslator::DataToXml(CGXByteBuffer& data, std::string& xml)
{
    int ret;
    CGXDLMSVariant value;
    CGXDataInfo di;
    CGXDLMSSettings settings(false);
    CGXDLMSTranslatorStructure tmp(m_OutputType, m_OmitXmlNameSpace, m_Hex, m_ShowStringAsHex, m_Comments, m_Tags);
    di.SetXml(&tmp);
    ret = GXHelpers::GetData(&settings, data, di, value);
    xml = di.GetXml()->ToString();
    return ret;
}

CGXByteBuffer& CGXDLMSTranslator::GetServerSystemTitle()
{
    return m_ServerSystemTitle;
}

void CGXDLMSTranslator::SetServerSystemTitle(CGXByteBuffer& value)
{
    m_ServerSystemTitle.Clear();
    m_ServerSystemTitle.Set(value.GetData() + value.GetPosition(), value.GetSize() - value.GetPosition());
}

CGXByteBuffer& CGXDLMSTranslator::GetDedicatedKey()
{
    return m_DedicatedKey;
}

void CGXDLMSTranslator::SetDedicatedKey(CGXByteBuffer& value)
{
    m_DedicatedKey.Clear();
    m_DedicatedKey.Set(value.GetData() + value.GetPosition(), value.GetSize() - value.GetPosition());
}
#endif //DLMS_IGNORE_XML_TRANSLATOR
