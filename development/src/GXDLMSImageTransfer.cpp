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

#include "../include/GXDLMSImageTransfer.h"
#include "../include/GXDLMSClient.h"
#include <sstream>
#include <fstream>
#include <stdint.h>
#include <algorithm>

#ifndef DLMS_IGNORE_IMAGE_TRANSFER
//Constructor.
CGXDLMSImageTransfer::CGXDLMSImageTransfer() :
    CGXDLMSObject(DLMS_OBJECT_TYPE_IMAGE_TRANSFER, "0.0.44.0.0.255", 0)
{
    InitAttributes();
}

//SN Constructor.
CGXDLMSImageTransfer::CGXDLMSImageTransfer(std::string ln, unsigned short sn) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_IMAGE_TRANSFER, ln, sn)
{
    InitAttributes();
}

void CGXDLMSImageTransfer::InitAttributes()
{
    m_ImageBlockSize = 200;
    m_MaximumImageSize = m_DeclaredImageSize = 0;
    m_VerifyImage = m_ActivateImage = NULL;
    m_ImageFirstNotTransferredBlockNumber = 0;
    m_ImageTransferEnabled = true;
    m_ImageTransferStatus = DLMS_IMAGE_TRANSFER_STATUS_NOT_INITIATED;
}

//LN Constructor.
CGXDLMSImageTransfer::CGXDLMSImageTransfer(std::string ln) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_IMAGE_TRANSFER, ln, 0)
{
    InitAttributes();
}

CGXDLMSImageTransfer::~CGXDLMSImageTransfer()
{
    for (std::vector<CGXDLMSImageActivateInfo*>::iterator it = m_ImageActivateInfo.begin();
        it != m_ImageActivateInfo.end(); ++it)
    {
        delete* it;
    }
    m_ImageActivateInfo.clear();
}

unsigned long CGXDLMSImageTransfer::GetImageBlockSize()
{
    return m_ImageBlockSize;
}
void CGXDLMSImageTransfer::SetImageBlockSize(unsigned long value)
{
    m_ImageBlockSize = value;
}

std::string& CGXDLMSImageTransfer::GetImageTransferredBlocksStatus()
{
    return m_ImageTransferredBlocksStatus;
}
void CGXDLMSImageTransfer::SetImageTransferredBlocksStatus(std::string value)
{
    m_ImageTransferredBlocksStatus = value;
}

/**
 Provides the ImageBlockNumber of the first ImageBlock not transferred.
 * NOTE If the Image is complete, the value returned should be above the
 * number of blocks calculated from the Image size and the ImageBlockSize
*/
unsigned long CGXDLMSImageTransfer::GetImageFirstNotTransferredBlockNumber()
{
    return m_ImageFirstNotTransferredBlockNumber;
}
void CGXDLMSImageTransfer::SetImageFirstNotTransferredBlockNumber(unsigned long value)
{
    m_ImageFirstNotTransferredBlockNumber = value;
}

/**
 * Controls enabling the Image transfer process. The method can
 * be invoked successfully only if the value of this attribute is true.
 */
bool CGXDLMSImageTransfer::GetImageTransferEnabled()
{
    return m_ImageTransferEnabled;
}
void CGXDLMSImageTransfer::SetImageTransferEnabled(bool value)
{
    m_ImageTransferEnabled = value;
}

/**
 * Holds the status of the Image transfer process.
 */
DLMS_IMAGE_TRANSFER_STATUS CGXDLMSImageTransfer::GetImageTransferStatus()
{
    return m_ImageTransferStatus;
}
void CGXDLMSImageTransfer::SetImageTransferStatus(DLMS_IMAGE_TRANSFER_STATUS value)
{
    m_ImageTransferStatus = value;
}

std::vector<CGXDLMSImageActivateInfo*>& CGXDLMSImageTransfer::GetImageActivateInfo()
{
    return m_ImageActivateInfo;
}

int CGXDLMSImageTransfer::ImageTransferInitiate(CGXDLMSClient* client, unsigned char* imageIdentifier, unsigned char imageIdentifierSize, long imageSize, std::vector<CGXByteBuffer>& reply)
{
    if (m_ImageBlockSize == 0)
    {
        //Invalid image block size"
        return DLMS_ERROR_CODE_INVALID_PARAMETER;
    }
    if (m_ImageBlockSize > client->GetMaxReceivePDUSize())
    {
        //Image block size is bigger than max PDU size.
        return DLMS_ERROR_CODE_INVALID_PARAMETER;
    }
    int ret;
    CGXByteBuffer data;
    CGXDLMSVariant identifier, size;
    identifier.Add(imageIdentifier, imageIdentifierSize);
    size = imageSize;
    data.SetUInt8(DLMS_DATA_TYPE_STRUCTURE);
    data.SetUInt8(2);
    if ((ret = GXHelpers::SetData(NULL, data, DLMS_DATA_TYPE_OCTET_STRING, identifier)) == 0 &&
        (ret = GXHelpers::SetData(NULL, data, DLMS_DATA_TYPE_UINT32, size)) == 0)
    {
        CGXDLMSVariant tmp = data;
        ret = client->Method(this, 1, tmp, DLMS_DATA_TYPE_ARRAY, reply);
    }
    return ret;
}

int CGXDLMSImageTransfer::ImageTransferInitiate(CGXDLMSClient* client, std::string imageIdentifier, long imageSize, std::vector<CGXByteBuffer>& reply)
{
    return ImageTransferInitiate(client, (unsigned char*)imageIdentifier.c_str(), (unsigned char)imageIdentifier.length(), imageSize, reply);
}

// Returns image blocks to send to the meter.
int CGXDLMSImageTransfer::GetImageBlocks(CGXByteBuffer& image, std::vector<CGXByteBuffer>& packets)
{
    int ret = 0;
    unsigned long cnt = (unsigned long)(image.GetSize() / m_ImageBlockSize);
    if (image.GetSize() % m_ImageBlockSize != 0)
    {
        ++cnt;
    }
    packets.clear();
    CGXDLMSVariant tmp;
    for (unsigned long pos = 0; pos != cnt; ++pos)
    {
        CGXByteBuffer data;
        CGXByteBuffer tmpImage;
        data.SetUInt8(DLMS_DATA_TYPE_STRUCTURE);
        data.SetUInt8(2);
        tmp = pos;
        if ((ret = GXHelpers::SetData(NULL, data, DLMS_DATA_TYPE_UINT32, tmp)) != 0)
        {
            break;
        }
        int bytes = (int)(image.GetSize() - ((pos + 1) * m_ImageBlockSize));
        //If last packet
        if (bytes < 0)
        {
            bytes = (int)(image.GetSize() - (pos * m_ImageBlockSize));
            tmpImage.Set(&image, pos * m_ImageBlockSize, bytes);
        }
        else
        {
            tmpImage.Set(&image, pos * m_ImageBlockSize, m_ImageBlockSize);
        }
        tmp = tmpImage;
        if ((ret = GXHelpers::SetData(NULL, data, DLMS_DATA_TYPE_OCTET_STRING, tmp)) != 0)
        {
            break;
        }
        packets.push_back(data);
    }
    return ret;
}

int CGXDLMSImageTransfer::ImageBlockTransfer(CGXDLMSClient* client, CGXByteBuffer& image, unsigned long& imageBlockCount, std::vector<CGXByteBuffer>& reply)
{
    int ret;
    std::vector<CGXByteBuffer> blocks;
    if ((ret = GetImageBlocks(image, blocks)) == 0)
    {
        imageBlockCount = (unsigned long)blocks.size();
        CGXDLMSVariant tmp;
        for (std::vector<CGXByteBuffer>::iterator it = blocks.begin(); it != blocks.end(); ++it)
        {
            tmp = *it;
            if ((ret = client->Method(this, 2, tmp, DLMS_DATA_TYPE_ARRAY, reply)) != 0)
            {
                break;
            }
        }
    }
    return ret;
}

int CGXDLMSImageTransfer::ImageVerify(CGXDLMSClient* client, std::vector<CGXByteBuffer>& reply)
{
    CGXDLMSVariant data((char)0);
    return client->Method(this, 3, data, reply);
}

int CGXDLMSImageTransfer::ImageActivate(CGXDLMSClient* client, std::vector<CGXByteBuffer>& reply)
{
    CGXDLMSVariant data((char)0);
    return client->Method(this, 4, data, reply);
}

// Returns amount of attributes.
int CGXDLMSImageTransfer::GetAttributeCount()
{
    return 7;
}

// Returns amount of methods.
int CGXDLMSImageTransfer::GetMethodCount()
{
    return 4;
}

void CGXDLMSImageTransfer::GetValues(std::vector<std::string>& values)
{
    values.clear();
    std::string ln;
    GetLogicalName(ln);
    values.push_back(ln);
    values.push_back(CGXDLMSVariant(m_ImageBlockSize).ToString());
    values.push_back(CGXDLMSVariant(m_ImageTransferredBlocksStatus).ToString());
    values.push_back(CGXDLMSVariant(m_ImageFirstNotTransferredBlockNumber).ToString());
    values.push_back(CGXDLMSVariant(m_ImageTransferEnabled).ToString());
    values.push_back(CGXDLMSVariant(m_ImageTransferStatus).ToString());
    std::stringstream sb;
    sb << '[';
    bool empty = true;
    for (std::vector<CGXDLMSImageActivateInfo*>::iterator it = m_ImageActivateInfo.begin();
        it != m_ImageActivateInfo.end(); ++it)
    {
        if (!empty)
        {
            sb << ", ";
        }
        empty = false;
        std::string str = (*it)->ToString();
        sb.write(str.c_str(), str.size());
    }
    sb << ']';
    values.push_back(sb.str());
}

void CGXDLMSImageTransfer::GetAttributeIndexToRead(bool all, std::vector<int>& attributes)
{
    //LN is static and read only once.
    if (all || CGXDLMSObject::IsLogicalNameEmpty(m_LN))
    {
        attributes.push_back(1);
    }
    //ImageBlockSize
    if (all || !IsRead(2))
    {
        attributes.push_back(2);
    }
    //ImageTransferredBlocksStatus
    if (all || !IsRead(3))
    {
        attributes.push_back(3);
    }
    //ImageFirstNotTransferredBlockNumber
    if (all || !IsRead(4))
    {
        attributes.push_back(4);
    }
    //ImageTransferEnabled
    if (all || !IsRead(5))
    {
        attributes.push_back(5);
    }
    //ImageTransferStatus
    if (all || !IsRead(6))
    {
        attributes.push_back(6);
    }
    //ImageActivateInfo
    if (all || !IsRead(7))
    {
        attributes.push_back(7);
    }
}

int CGXDLMSImageTransfer::SaveTransferState()
{
    if (m_ImageFile.empty()) return DLMS_ERROR_CODE_HARDWARE_FAULT;
    std::ofstream out((m_ImageFile + ".state").c_str(), std::ios::binary | std::ios::trunc);
    uint32_t header[] = {0x47584932, (uint32_t)m_DeclaredImageSize, (uint32_t)m_ImageBlockSize,
        (uint32_t)m_ImageTransferStatus, (uint32_t)m_ImageTransferredBlocksStatus.size()};
    out.write((char*)header, sizeof(header));
    out.write(m_ImageTransferredBlocksStatus.data(), m_ImageTransferredBlocksStatus.size());
    return out ? 0 : DLMS_ERROR_CODE_HARDWARE_FAULT;
}

int CGXDLMSImageTransfer::ConfigureStorage(std::string path, unsigned long maximumImageSize,
    int (*verify)(const char*, unsigned long), int (*activate)(const char*, unsigned long))
{
    if (path.empty() || !maximumImageSize || maximumImageSize > 16 * 1024 * 1024 || !m_ImageBlockSize) return DLMS_ERROR_CODE_INVALID_PARAMETER;
    m_ImageFile = path; m_MaximumImageSize = maximumImageSize; m_VerifyImage = verify; m_ActivateImage = activate;
    std::ifstream in((path + ".state").c_str(), std::ios::binary);
    if (!in) return 0;
    uint32_t header[5];
    if (!in.read((char*)header, sizeof(header)) || header[0] != 0x47584932 || !header[1] || header[1] > maximumImageSize ||
        header[2] != m_ImageBlockSize || header[3] > DLMS_IMAGE_TRANSFER_STATUS_ACTIVATION_FAILED ||
        header[4] != (header[1] + m_ImageBlockSize - 1) / m_ImageBlockSize) return DLMS_ERROR_CODE_HARDWARE_FAULT;
    std::string bits(header[4], '0');
    if (!in.read(&bits[0], bits.size()) || bits.find_first_not_of("01") != std::string::npos) return DLMS_ERROR_CODE_HARDWARE_FAULT;
    m_DeclaredImageSize = header[1]; m_ImageTransferStatus = (DLMS_IMAGE_TRANSFER_STATUS)header[3]; m_ImageTransferredBlocksStatus = bits;
    m_ImageFirstNotTransferredBlockNumber = (unsigned long)bits.find('0');
    if (m_ImageFirstNotTransferredBlockNumber > bits.size()) m_ImageFirstNotTransferredBlockNumber = (unsigned long)bits.size();
    return 0;
}

int CGXDLMSImageTransfer::Invoke(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
{
    if (!m_ImageTransferEnabled || m_ImageFile.empty()) { e.SetError(DLMS_ERROR_CODE_READ_WRITE_DENIED); return 0; }
    CGXDLMSVariant& args = e.GetParameters();
    if (e.GetIndex() == 1) {
        if (args.vt != DLMS_DATA_TYPE_STRUCTURE || args.Arr.size() != 2 || args.Arr[0].vt != DLMS_DATA_TYPE_OCTET_STRING ||
            args.Arr[0].GetSize() < 1 || args.Arr[0].GetSize() > 128 || args.Arr[1].vt != DLMS_DATA_TYPE_UINT32 || !m_ImageBlockSize) {
            e.SetError(DLMS_ERROR_CODE_READ_WRITE_DENIED); return 0;
        }
        unsigned long size = args.Arr[1].ToInteger();
        if (!size || size > m_MaximumImageSize) { e.SetError(DLMS_ERROR_CODE_READ_WRITE_DENIED); return 0; }
        std::ofstream image(m_ImageFile.c_str(), std::ios::binary | std::ios::trunc);
        if (!image) { e.SetError(DLMS_ERROR_CODE_HARDWARE_FAULT); return 0; }
        image.seekp(size - 1); image.put(0); image.close();
        if (!image) { e.SetError(DLMS_ERROR_CODE_HARDWARE_FAULT); return 0; }
        m_DeclaredImageSize = size; m_ImageFirstNotTransferredBlockNumber = 0;
        m_ImageTransferredBlocksStatus.assign((size + m_ImageBlockSize - 1) / m_ImageBlockSize, '0');
        m_ImageTransferStatus = DLMS_IMAGE_TRANSFER_STATUS_INITIATED;
        for (size_t pos = 0; pos < m_ImageActivateInfo.size(); ++pos) delete m_ImageActivateInfo[pos];
        m_ImageActivateInfo.clear(); CGXDLMSImageActivateInfo* item = new CGXDLMSImageActivateInfo();
        item->SetSize(size); CGXByteBuffer id; id.Set(args.Arr[0].byteArr, args.Arr[0].GetSize()); item->SetIdentification(id); m_ImageActivateInfo.push_back(item);
        e.SetError((DLMS_ERROR_CODE)SaveTransferState());
    }
    else if (e.GetIndex() == 2) {
        if (args.vt != DLMS_DATA_TYPE_STRUCTURE || args.Arr.size() != 2 || args.Arr[0].vt != DLMS_DATA_TYPE_UINT32 ||
            args.Arr[1].vt != DLMS_DATA_TYPE_OCTET_STRING || m_ImageTransferStatus != DLMS_IMAGE_TRANSFER_STATUS_INITIATED) {
            e.SetError(DLMS_ERROR_CODE_READ_WRITE_DENIED); return 0;
        }
        unsigned long block = args.Arr[0].ToInteger();
        if (block >= m_ImageTransferredBlocksStatus.size()) { e.SetError(DLMS_ERROR_CODE_READ_WRITE_DENIED); return 0; }
        unsigned long offset = block * m_ImageBlockSize;
        unsigned long expected = std::min(m_ImageBlockSize, m_DeclaredImageSize - offset);
        if ((unsigned long)args.Arr[1].GetSize() != expected) { e.SetError(DLMS_ERROR_CODE_READ_WRITE_DENIED); return 0; }
        std::fstream image(m_ImageFile.c_str(), std::ios::binary | std::ios::in | std::ios::out);
        image.seekp(offset); image.write((char*)args.Arr[1].byteArr, expected); image.close();
        if (!image) { e.SetError(DLMS_ERROR_CODE_HARDWARE_FAULT); return 0; }
        m_ImageTransferredBlocksStatus[block] = '1';
        size_t first = m_ImageTransferredBlocksStatus.find('0');
        m_ImageFirstNotTransferredBlockNumber = (unsigned long)(first == std::string::npos ? m_ImageTransferredBlocksStatus.size() : first);
        e.SetError((DLMS_ERROR_CODE)SaveTransferState());
    }
    else if (e.GetIndex() == 3) {
        if (!m_DeclaredImageSize || m_ImageTransferredBlocksStatus.find('0') != std::string::npos || !m_VerifyImage ||
            m_VerifyImage(m_ImageFile.c_str(), m_DeclaredImageSize) != 0) {
            m_ImageTransferStatus = DLMS_IMAGE_TRANSFER_STATUS_VERIFICATION_FAILED; e.SetError(DLMS_ERROR_CODE_READ_WRITE_DENIED);
        } else m_ImageTransferStatus = DLMS_IMAGE_TRANSFER_STATUS_VERIFICATION_SUCCESSFUL;
        int ret = SaveTransferState(); if (ret) e.SetError((DLMS_ERROR_CODE)ret);
    }
    else if (e.GetIndex() == 4) {
        if (m_ImageTransferStatus != DLMS_IMAGE_TRANSFER_STATUS_VERIFICATION_SUCCESSFUL || !m_VerifyImage ||
            m_VerifyImage(m_ImageFile.c_str(), m_DeclaredImageSize) != 0 || !m_ActivateImage || m_ActivateImage(m_ImageFile.c_str(), m_DeclaredImageSize) != 0) {
            m_ImageTransferStatus = DLMS_IMAGE_TRANSFER_STATUS_ACTIVATION_FAILED; e.SetError(DLMS_ERROR_CODE_READ_WRITE_DENIED);
        } else m_ImageTransferStatus = DLMS_IMAGE_TRANSFER_STATUS_ACTIVATION_SUCCESSFUL;
        int ret = SaveTransferState(); if (ret) e.SetError((DLMS_ERROR_CODE)ret);
    }
    else e.SetError(DLMS_ERROR_CODE_READ_WRITE_DENIED);
    return 0;
}

int CGXDLMSImageTransfer::GetDataType(int index, DLMS_DATA_TYPE& type)
{
    if (index == 1)
    {
        type = DLMS_DATA_TYPE_OCTET_STRING;
        return DLMS_ERROR_CODE_OK;
    }
    if (index == 2)
    {
        type = DLMS_DATA_TYPE_UINT32;
        return DLMS_ERROR_CODE_OK;
    }
    if (index == 3)
    {
        type = DLMS_DATA_TYPE_BIT_STRING;
        return DLMS_ERROR_CODE_OK;
    }
    if (index == 4)
    {
        type = DLMS_DATA_TYPE_UINT32;
        return DLMS_ERROR_CODE_OK;
    }
    if (index == 5)
    {
        type = DLMS_DATA_TYPE_BOOLEAN;
        return DLMS_ERROR_CODE_OK;
    }
    if (index == 6)
    {
        type = DLMS_DATA_TYPE_ENUM;
        return DLMS_ERROR_CODE_OK;
    }
    if (index == 7)
    {
        type = DLMS_DATA_TYPE_ARRAY;
        return DLMS_ERROR_CODE_OK;
    }
    return DLMS_ERROR_CODE_INVALID_PARAMETER;
}

// Returns value of given attribute.
int CGXDLMSImageTransfer::GetValue(CGXDLMSSettings& settings, CGXDLMSValueEventArg& e)
{
    if (e.GetIndex() == 1)
    {
        int ret;
        CGXDLMSVariant tmp;
        if ((ret = GetLogicalName(this, tmp)) != 0)
        {
            return ret;
        }
        e.SetValue(tmp);
        return DLMS_ERROR_CODE_OK;
    }
    if (e.GetIndex() == 2)
    {
        e.SetValue(GetImageBlockSize());
        return DLMS_ERROR_CODE_OK;
    }
    if (e.GetIndex() == 3)
    {
        e.SetValue(m_ImageTransferredBlocksStatus);
        return DLMS_ERROR_CODE_OK;
    }
    if (e.GetIndex() == 4)
    {
        e.SetValue(m_ImageFirstNotTransferredBlockNumber);
        return DLMS_ERROR_CODE_OK;
    }
    if (e.GetIndex() == 5)
    {
        e.SetValue(m_ImageTransferEnabled);
        return DLMS_ERROR_CODE_OK;

    }
    if (e.GetIndex() == 6)
    {
        e.SetValue(m_ImageTransferStatus);
        return DLMS_ERROR_CODE_OK;
    }
    if (e.GetIndex() == 7)
    {
        e.SetByteArray(true);
        CGXByteBuffer data;
        data.SetUInt8(DLMS_DATA_TYPE_ARRAY);
        //ImageActivateInfo is returned only after verification is succeeded.
        if (m_ImageTransferStatus != DLMS_IMAGE_TRANSFER_STATUS_VERIFICATION_SUCCESSFUL)
        {
            data.SetUInt8(0);
        }
        else
        {
            GXHelpers::SetObjectCount((unsigned long)m_ImageActivateInfo.size(), data); //Count
            int ret;
            CGXDLMSVariant size;
            for (std::vector<CGXDLMSImageActivateInfo*>::iterator it = m_ImageActivateInfo.begin(); it != m_ImageActivateInfo.end(); ++it)
            {
                data.SetUInt8(DLMS_DATA_TYPE_STRUCTURE);
                data.SetUInt8(3);//Item count.
                size = (*it)->GetSize();
                CGXDLMSVariant id((*it)->GetIdentification());
                CGXDLMSVariant signature((*it)->GetSignature());
                if ((ret = GXHelpers::SetData(&settings, data, DLMS_DATA_TYPE_UINT32, size)) != 0 ||
                    (ret = GXHelpers::SetData(&settings, data, DLMS_DATA_TYPE_OCTET_STRING, id)) != 0 ||
                    (ret = GXHelpers::SetData(&settings, data, DLMS_DATA_TYPE_OCTET_STRING, signature)) != 0)
                {
                    return ret;
                }
            }
        }
        e.SetValue(data);
        return DLMS_ERROR_CODE_OK;
    }
    return DLMS_ERROR_CODE_INVALID_PARAMETER;
}

// Set value of given attribute.
int CGXDLMSImageTransfer::SetValue(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
{
    if (e.GetIndex() == 1)
    {
        return SetLogicalName(this, e.GetValue());
    }
    else if (e.GetIndex() == 2)
    {
        m_ImageBlockSize = e.GetValue().ToInteger();
    }
    else if (e.GetIndex() == 3)
    {
        m_ImageTransferredBlocksStatus = e.GetValue().ToString();
    }
    else if (e.GetIndex() == 4)
    {
        m_ImageFirstNotTransferredBlockNumber = e.GetValue().ToInteger();
    }
    else if (e.GetIndex() == 5)
    {
        m_ImageTransferEnabled = e.GetValue().boolVal;
    }
    else if (e.GetIndex() == 6)
    {
        m_ImageTransferStatus = (DLMS_IMAGE_TRANSFER_STATUS)e.GetValue().ToInteger();
    }
    else if (e.GetIndex() == 7)
    {
        for (std::vector<CGXDLMSImageActivateInfo*>::iterator it = m_ImageActivateInfo.begin();
            it != m_ImageActivateInfo.end(); ++it)
        {
            delete* it;
        }
        m_ImageActivateInfo.clear();
        if (e.GetValue().vt == DLMS_DATA_TYPE_ARRAY)
        {
            CGXDLMSVariant tmp;
            for (std::vector<CGXDLMSVariant>::iterator it = e.GetValue().Arr.begin(); it != e.GetValue().Arr.end(); ++it)
            {
                CGXDLMSImageActivateInfo* item = new CGXDLMSImageActivateInfo();
                item->SetSize((*it).Arr[0].ToInteger());
                CGXByteBuffer id, sic;
                id.Set((*it).Arr[1].byteArr, (*it).Arr[1].GetSize());
                sic.Set((*it).Arr[2].byteArr, (*it).Arr[2].GetSize());
                item->SetIdentification(id);
                item->SetSignature(sic);
                m_ImageActivateInfo.push_back(item);
            }
        }
    }
    else
    {
        return DLMS_ERROR_CODE_INVALID_PARAMETER;
    }
    return DLMS_ERROR_CODE_OK;
}
#endif //DLMS_IGNORE_IMAGE_TRANSFER
