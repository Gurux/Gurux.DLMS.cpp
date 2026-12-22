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

#include "../include/GXServerReply.h"
#include "../include/GXDLMSServer.h"
#include "../include/GXDLMS.h"
#include "../include/GXDLMSObjectFactory.h"
#include "../include/GXDLMSProfileGeneric.h"
#include "../include/GXDLMSAssociationShortName.h"
#include "../include/GXDLMSAssociationLogicalName.h"
#include "../include/GXDLMSClient.h"
#include "../include/GXAPDU.h"
#include "../include/GXSecure.h"
#include "../include/GXDLMSValueEventCollection.h"
#include "../include/GXDLMSLNCommandHandler.h"
#include "../include/GXDLMSSNCommandHandler.h"

#include "GXMonotonicClock.h"

/** Select the negotiated transport for data, control and error responses.
 * Buffers remain caller-owned; the selected encoder consumes sent input bytes.
 * Raw PLC has no HDLC control frames, so empty control responses are omitted. */
static int FrameServerReply(CGXDLMSSettings& settings, DLMS_COMMAND command,
    unsigned char frame, CGXByteBuffer* data, CGXByteBuffer& reply)
{
    if (settings.GetInterfaceType() == DLMS_INTERFACE_TYPE_PLC ||
        settings.GetInterfaceType() == DLMS_INTERFACE_TYPE_PLC_HDLC)
    {
        if (settings.GetInterfaceType() == DLMS_INTERFACE_TYPE_PLC &&
            (data == NULL || data->Available() == 0))
        {
            return 0;
        }
        return CGXDLMS::GetMacFrame(settings, frame, 0, data, reply);
    }
    if (settings.GetInterfaceType() == DLMS_INTERFACE_TYPE_WRAPPER && data != NULL)
    {
        return CGXDLMS::GetWrapperFrame(settings, command, *data, reply);
    }
    return CGXDLMS::GetHdlcFrame(settings, frame, data, reply);
}

CGXDLMSServer::CGXDLMSServer(bool logicalNameReferencing,
    DLMS_INTERFACE_TYPE type) : m_Transaction(NULL), m_Settings(true)
{
    InitServer(logicalNameReferencing, type);
}

void CGXDLMSServer::InitServer(bool logicalNameReferencing, DLMS_INTERFACE_TYPE type)
{
#ifndef DLMS_IGNORE_IEC_HDLC_SETUP
    m_Hdlc = NULL;
#endif //DLMS_IGNORE_IEC_HDLC_SETUP
#ifndef DLMS_IGNORE_TCP_UDP_SETUP
    m_Wrapper = NULL;
#endif //DLMS_IGNORE_TCP_UDP_SETUP
    m_DataReceived = 0;
    m_FrameReceived = 0;
    m_SignedBlockNumber = 0;
    m_Settings.SetUseLogicalNameReferencing(logicalNameReferencing);
    m_Settings.SetInterfaceType(type);
    m_Settings.GetPlcSettings().Reset();
    if (GetUseLogicalNameReferencing())
    {
        SetConformance((DLMS_CONFORMANCE)(DLMS_CONFORMANCE_BLOCK_TRANSFER_WITH_ACTION |
            DLMS_CONFORMANCE_BLOCK_TRANSFER_WITH_SET_OR_WRITE |
            DLMS_CONFORMANCE_BLOCK_TRANSFER_WITH_GET_OR_READ |
            DLMS_CONFORMANCE_SET | DLMS_CONFORMANCE_SELECTIVE_ACCESS |
            DLMS_CONFORMANCE_ACTION | DLMS_CONFORMANCE_MULTIPLE_REFERENCES |
            DLMS_CONFORMANCE_GET | DLMS_CONFORMANCE_GENERAL_PROTECTION |
            DLMS_CONFORMANCE_ACCESS));
    }
    else
    {
        SetConformance((DLMS_CONFORMANCE)(DLMS_CONFORMANCE_INFORMATION_REPORT |
            DLMS_CONFORMANCE_READ | DLMS_CONFORMANCE_UN_CONFIRMED_WRITE |
            DLMS_CONFORMANCE_WRITE | DLMS_CONFORMANCE_PARAMETERIZED_ACCESS |
            DLMS_CONFORMANCE_MULTIPLE_REFERENCES |
            DLMS_CONFORMANCE_GENERAL_PROTECTION));
    }
    Reset();
}

#ifndef DLMS_IGNORE_ASSOCIATION_LOGICAL_NAME
#ifndef DLMS_IGNORE_IEC_HDLC_SETUP
CGXDLMSServer::CGXDLMSServer(
    CGXDLMSAssociationLogicalName* ln,
    CGXDLMSIecHdlcSetup* hdlc) :
    m_Transaction(NULL), m_Settings(true)
{
    InitServer(true, DLMS_INTERFACE_TYPE_HDLC);
    m_Settings.GetObjects().push_back(ln);
    m_Settings.GetObjects().push_back(hdlc);
    m_Hdlc = hdlc;
}
#endif //DLMS_IGNORE_IEC_HDLC_SETUP

CGXDLMSServer::CGXDLMSServer(
    CGXDLMSAssociationLogicalName* ln,
    CGXDLMSTcpUdpSetup* wrapper) :
    m_Transaction(NULL), m_Settings(true)
{
    InitServer(true, DLMS_INTERFACE_TYPE_WRAPPER);
    m_Settings.GetObjects().push_back(ln);
    m_Settings.GetObjects().push_back(wrapper);
    m_Wrapper = wrapper;
}
#endif //DLMS_IGNORE_ASSOCIATION_LOGICAL_NAME

#ifndef DLMS_IGNORE_ASSOCIATION_SHORT_NAME
#ifndef DLMS_IGNORE_IEC_HDLC_SETUP
CGXDLMSServer::CGXDLMSServer(
    CGXDLMSAssociationShortName* sn,
    CGXDLMSIecHdlcSetup* hdlc) :
    m_Transaction(NULL), m_Settings(true)
{
    InitServer(false, DLMS_INTERFACE_TYPE_HDLC);
    m_Settings.GetObjects().push_back(sn);
    m_Settings.GetObjects().push_back(hdlc);
    m_Hdlc = hdlc;
}
#endif //DLMS_IGNORE_IEC_HDLC_SETUP

CGXDLMSServer::CGXDLMSServer(
    CGXDLMSAssociationShortName* sn,
    CGXDLMSTcpUdpSetup* wrapper) :
    m_Transaction(NULL), m_Settings(true)
{
    InitServer(false, DLMS_INTERFACE_TYPE_WRAPPER);
    m_Settings.GetObjects().push_back(sn);
    m_Settings.GetObjects().push_back(wrapper);
    m_Wrapper = wrapper;
}
#endif //DLMS_IGNORE_ASSOCIATION_SHORT_NAME

CGXDLMSServer::~CGXDLMSServer()
{

}

unsigned long CGXDLMSServer::GetPushClientAddress()
{
    return m_Settings.GetPushClientAddress();
}

void CGXDLMSServer::SetPushClientAddress(unsigned long value)
{
    m_Settings.SetPushClientAddress(value);
}

#ifndef DLMS_IGNORE_IEC_HDLC_SETUP
CGXDLMSIecHdlcSetup* CGXDLMSServer::GetHdlc()
{
    return m_Hdlc;
}

void CGXDLMSServer::SetHdlc(CGXDLMSIecHdlcSetup* value)
{
    m_Hdlc = value;
}
#endif //DLMS_IGNORE_IEC_HDLC_SETUP

#ifndef DLMS_IGNORE_TCP_UDP_SETUP

CGXDLMSTcpUdpSetup* CGXDLMSServer::GetWrapper()
{
    return m_Wrapper;
}

void CGXDLMSServer::SetWrapper(CGXDLMSTcpUdpSetup* value)
{
    m_Wrapper = value;
}
#endif //DLMS_IGNORE_TCP_UDP_SETUP

CGXDLMSObjectCollection& CGXDLMSServer::GetItems()
{
    return m_Settings.GetObjects();
}

void CGXDLMSServer::SetCipher(CGXCipher* value)
{
    m_Settings.SetCipher(value);
}

CGXDLMSSettings& CGXDLMSServer::GetSettings()
{
    return m_Settings;
}

CGXByteBuffer& CGXDLMSServer::GetStoCChallenge()
{
    return m_Settings.GetStoCChallenge();
}

void CGXDLMSServer::SetStoCChallenge(CGXByteBuffer& value)
{
    m_Settings.SetUseCustomChallenge(value.GetSize() != 0);
    m_Settings.SetStoCChallenge(value);
}

DLMS_INTERFACE_TYPE CGXDLMSServer::GetInterfaceType()
{
    return m_Settings.GetInterfaceType();
}

void CGXDLMSServer::SetStartingPacketIndex(int value)
{
    m_Settings.SetBlockIndex(value);
}

int CGXDLMSServer::GetInvokeID()
{
    return m_Settings.GetInvokeID();
}

CGXDLMSLimits& CGXDLMSServer::GetLimits()
{
    return m_Settings.GetHdlcSettings();
}

CGXHdlcSettings& CGXDLMSServer::GetHdlcSettings()
{
    return m_Settings.GetHdlcSettings();
}

unsigned short CGXDLMSServer::GetMaxReceivePDUSize()
{
    return m_Settings.GetMaxServerPDUSize();
}

void CGXDLMSServer::SetMaxReceivePDUSize(unsigned short value)
{
    m_Settings.SetMaxServerPDUSize(value);
}

bool CGXDLMSServer::GetUseLogicalNameReferencing()
{
    return m_Settings.GetUseLogicalNameReferencing();
}

/**
 * @param value
 *            Is Logical Name referencing used.
 */
void CGXDLMSServer::SetUseLogicalNameReferencing(bool value)
{
    m_Settings.SetUseLogicalNameReferencing(value);
}

int CGXDLMSServer::Initialize()
{
    CGXDLMSObject* associationObject = NULL;
    m_Initialized = true;
    std::string ln;
    for (CGXDLMSObjectCollection::iterator it = m_Settings.GetObjects().begin(); it != m_Settings.GetObjects().end(); ++it)
    {
        (*it)->GetLogicalName(ln);
        if (ln.size() == 0)
        {
            //Invalid Logical Name.
            return DLMS_ERROR_CODE_INVALID_LOGICAL_NAME;
        }
        if ((*it)->GetObjectType() == DLMS_OBJECT_TYPE_PROFILE_GENERIC)
        {
            CGXDLMSProfileGeneric* pg = (CGXDLMSProfileGeneric*)(*it);
            if (pg->GetProfileEntries() < 1)
            {
                return DLMS_ERROR_CODE_INVALID_PARAMETER;
            }
            if (pg->GetCapturePeriod() > 0)
            {
                //TODO: Start thread. new GXProfileGenericUpdater(this, pg).start();
            }
        }
#ifndef DLMS_IGNORE_ASSOCIATION_SHORT_NAME
        else if ((*it)->GetObjectType() == DLMS_OBJECT_TYPE_ASSOCIATION_SHORT_NAME
            && !m_Settings.GetUseLogicalNameReferencing())
        {
            CGXDLMSObjectCollection& list = ((CGXDLMSAssociationShortName*)*it)->GetObjectList();
            if (list.size() == 0)
            {
                list.insert(list.end(), GetItems().begin(), GetItems().end());
            }
            associationObject = *it;
        }
#endif //DLMS_IGNORE_ASSOCIATION_SHORT_NAME
#ifndef DLMS_IGNORE_ASSOCIATION_LOGICAL_NAME
        else if ((*it)->GetObjectType() == DLMS_OBJECT_TYPE_ASSOCIATION_LOGICAL_NAME
            && m_Settings.GetUseLogicalNameReferencing())
        {
            CGXDLMSObjectCollection& list = ((CGXDLMSAssociationLogicalName*)*it)->GetObjectList();
            if (list.size() == 0)
            {
                list.insert(list.end(), GetItems().begin(), GetItems().end());
            }
            associationObject = *it;
            ((CGXDLMSAssociationLogicalName*)*it)->GetXDLMSContextInfo().SetMaxReceivePduSize(m_Settings.GetMaxServerPDUSize());
            ((CGXDLMSAssociationLogicalName*)*it)->GetXDLMSContextInfo().SetMaxSendPduSize(m_Settings.GetMaxServerPDUSize());
            ((CGXDLMSAssociationLogicalName*)*it)->GetXDLMSContextInfo().SetConformance(m_Settings.GetProposedConformance());
        }
#endif //DLMS_IGNORE_ASSOCIATION_LOGICAL_NAME
    }
    if (associationObject == NULL)
    {
        if (GetUseLogicalNameReferencing())
        {
#ifndef DLMS_IGNORE_ASSOCIATION_LOGICAL_NAME
            CGXDLMSAssociationLogicalName* it2 = (CGXDLMSAssociationLogicalName*)CGXDLMSObjectFactory::CreateObject(DLMS_OBJECT_TYPE_ASSOCIATION_LOGICAL_NAME);
            CGXDLMSObjectCollection& list = it2->GetObjectList();
            GetItems().push_back(it2);
            list.insert(list.end(), GetItems().begin(), GetItems().end());
            ((CGXDLMSAssociationLogicalName*)it2)->GetXDLMSContextInfo().SetMaxReceivePduSize(m_Settings.GetMaxServerPDUSize());
            ((CGXDLMSAssociationLogicalName*)it2)->GetXDLMSContextInfo().SetMaxSendPduSize(m_Settings.GetMaxServerPDUSize());
            ((CGXDLMSAssociationLogicalName*)it2)->GetXDLMSContextInfo().SetConformance(m_Settings.GetProposedConformance());
#endif //DLMS_IGNORE_ASSOCIATION_LOGICAL_NAME
        }
        else
        {
#ifndef DLMS_IGNORE_ASSOCIATION_SHORT_NAME
            CGXDLMSAssociationShortName* it2 = (CGXDLMSAssociationShortName*)CGXDLMSObjectFactory::CreateObject(DLMS_OBJECT_TYPE_ASSOCIATION_SHORT_NAME);
            CGXDLMSObjectCollection& list = it2->GetObjectList();
            GetItems().push_back(it2);
            list.insert(list.end(), GetItems().begin(), GetItems().end());
#endif //DLMS_IGNORE_ASSOCIATION_SHORT_NAME
        }
    }
    // Arrange items by Short Name.

    if (!m_Settings.GetUseLogicalNameReferencing())
    {
        UpdateShortNames(false);
    }
    return 0;
}


int CGXDLMSServer::UpdateShortNames()
{
    return UpdateShortNames(true);
}

int CGXDLMSServer::UpdateShortNames(bool force)
{
    int ret;
    short sn = 0xA0;
    unsigned char offset, count;
    for (CGXDLMSObjectCollection::iterator it = m_Settings.GetObjects().begin();
        it != m_Settings.GetObjects().end(); ++it)
    {
        if ((*it)->GetObjectType() == DLMS_OBJECT_TYPE_ASSOCIATION_LOGICAL_NAME ||
            (*it)->GetObjectType() == DLMS_OBJECT_TYPE_ASSOCIATION_SHORT_NAME)
        {
            continue;
        }
        // Generate Short Name if not given.
        if (force || (*it)->GetShortName() == 0)
        {
            (*it)->SetShortName(sn);
            // Add method index addresses.
            if ((ret = CGXDLMS::GetActionInfo((*it)->GetObjectType(), offset, count)) != 0)
            {
                return ret;
            }
            if (count != 0)
            {
                sn += offset + (8 * count);
            }
            else
            {
                // If there are no methods.
                // Add attribute index addresses.
                sn += 8 * (*it)->GetAttributeCount();
            }
        }
        else
        {
            sn = (*it)->GetShortName();
        }
    }
    return 0;
}

void CGXDLMSServer::Reset(bool connected)
{
    m_SignedBlocks.Clear();
    if (m_Transaction != NULL)
    {
        delete m_Transaction;
        m_Transaction = NULL;
    }
    m_Settings.SetProtocolVersion(NULL);
    m_Settings.SetCount(0);
    m_Settings.SetIndex(0);
    m_Settings.SetConnected(DLMS_CONNECTION_STATE_NONE);
    m_ReceivedData.Clear();
    m_ReplyData.Clear();
    if (!connected)
    {
        m_Info.Clear();
        m_Settings.SetServerAddress(0);
        m_Settings.SetClientAddress(0);
    }

    m_Settings.SetAuthentication(DLMS_AUTHENTICATION_NONE);
    if (m_Settings.GetCipher() != NULL)
    {
        if (!connected)
        {
            m_Settings.GetCipher()->Reset();
        }
        else
        {
            m_Settings.GetCipher()->SetSecurity(DLMS_SECURITY_NONE);
        }
    }
}

void CGXDLMSServer::Reset()
{
    Reset(false);
}

/**
    * Parse AARQ request that client send and returns AARE request.
    *
    * @return Reply to the client.
    */
int CGXDLMSServer::HandleAarqRequest(
    CGXByteBuffer& data,
    CGXDLMSConnectionEventArgs& connectionInfo)
{
    int ret;
    CGXByteBuffer error;
    DLMS_ASSOCIATION_RESULT result;
    DLMS_SOURCE_DIAGNOSTIC diagnostic;
    m_Settings.GetCtoSChallenge().Clear();
    if (!m_Settings.GetUseCustomChallenge())
    {
        m_Settings.GetStoCChallenge().Clear();
    }
    if (m_Settings.GetInterfaceType() == DLMS_INTERFACE_TYPE_WRAPPER)
    {
        Reset(true);
    }
#ifndef DLMS_IGNORE_XML_TRANSLATOR
    ret = CGXAPDU::ParsePDU(m_Settings, m_Settings.GetCipher(), data, result, diagnostic, NULL);
#else
    ret = CGXAPDU::ParsePDU(m_Settings, m_Settings.GetCipher(), data, result, diagnostic);
#endif //DLMS_IGNORE_XML_TRANSLATOR

    if (ret == DLMS_ERROR_CODE_INVOCATION_COUNTER_TOO_SMALL ||
        ret == DLMS_ERROR_CODE_INVALID_DECIPHERING_ERROR ||
        ret == DLMS_ERROR_CODE_INVALID_SECURITY_SUITE)
    {
        if (CGXDLMS::UseHdlc(m_Settings.GetInterfaceType()))
        {
            m_ReplyData.Set(LLC_REPLY_BYTES, 3);
        }
        m_ReplyData.SetUInt8(DLMS_COMMAND_EXCEPTION_RESPONSE);
        m_ReplyData.SetUInt8(DLMS_EXCEPTION_STATE_ERROR_SERVICE_UNKNOWN);
        if (ret == DLMS_ERROR_CODE_INVOCATION_COUNTER_TOO_SMALL)
        {
            m_ReplyData.SetUInt8(DLMS_EXCEPTION_SERVICE_ERROR_INVOCATION_COUNTER_ERROR);
            m_ReplyData.SetUInt32((uint32_t)m_Settings.GetExpectedInvocationCounter());
        }
        else
        {
            m_ReplyData.SetUInt8(DLMS_EXCEPTION_SERVICE_ERROR_DECIPHERING_ERROR);
        }
        return 0;
    }
    if (ret != 0)
    {
        return ret;
    }
    if (result == DLMS_ASSOCIATION_RESULT_ACCEPTED)
    {
        if (m_Settings.GetDLMSVersion() < 6)
        {
            result = DLMS_ASSOCIATION_RESULT_PERMANENT_REJECTED;
            diagnostic = DLMS_SOURCE_DIAGNOSTIC_NO_REASON_GIVEN;
            error.SetUInt8(0xE);
            error.SetUInt8(DLMS_CONFIRMED_SERVICE_ERROR_INITIATE_ERROR);
            error.SetUInt8(DLMS_SERVICE_ERROR_INITIATE);
            error.SetUInt8(DLMS_INITIATE_DLMS_VERSION_TOO_LOW);
            m_Settings.SetDLMSVersion(6);
        }
        else if (m_Settings.GetCipher() != NULL && !m_Settings.GetCipher()->IsCiphered() && m_Settings.GetCipher()->GetDedicatedKey().GetSize() != 0)
        {
            result = DLMS_ASSOCIATION_RESULT_PERMANENT_REJECTED;
            diagnostic = DLMS_SOURCE_DIAGNOSTIC_NO_REASON_GIVEN;
            error.SetUInt8(0xE);
            error.SetUInt8(DLMS_CONFIRMED_SERVICE_ERROR_INITIATE_ERROR);
            error.SetUInt8(DLMS_SERVICE_ERROR_INITIATE);
            error.SetUInt8(DLMS_INITIATE_INCOMPATIBLE_CONFORMANCE);
            m_Settings.GetCipher()->GetDedicatedKey().Clear();
        }
        else if (m_Settings.GetMaxPduSize() < 64)
        {
            result = DLMS_ASSOCIATION_RESULT_PERMANENT_REJECTED;
            diagnostic = DLMS_SOURCE_DIAGNOSTIC_NO_REASON_GIVEN;
            error.SetUInt8(0xE);
            error.SetUInt8(DLMS_CONFIRMED_SERVICE_ERROR_INITIATE_ERROR);
            error.SetUInt8(DLMS_SERVICE_ERROR_INITIATE);
            error.SetUInt8(DLMS_INITIATE_PDU_SIZE_TOOSHORT);
            m_Settings.SetMaxReceivePDUSize(64);
        }
        else if (m_Settings.GetNegotiatedConformance() == 0)
        {
            result = DLMS_ASSOCIATION_RESULT_PERMANENT_REJECTED;
            diagnostic = DLMS_SOURCE_DIAGNOSTIC_NO_REASON_GIVEN;
            error.SetUInt8(0xE);
            error.SetUInt8(DLMS_CONFIRMED_SERVICE_ERROR_INITIATE_ERROR);
            error.SetUInt8(DLMS_SERVICE_ERROR_INITIATE);
            error.SetUInt8(DLMS_INITIATE_INCOMPATIBLE_CONFORMANCE);
        }
        else if (diagnostic != DLMS_SOURCE_DIAGNOSTIC_NONE)
        {
            result = DLMS_ASSOCIATION_RESULT_PERMANENT_REJECTED;
            diagnostic = DLMS_SOURCE_DIAGNOSTIC_APPLICATION_CONTEXT_NAME_NOT_SUPPORTED;
            InvalidConnection(connectionInfo);
        }
        else
        {
            diagnostic = ValidateAuthentication(m_Settings.GetAuthentication(), m_Settings.GetPassword());
            if (diagnostic != DLMS_SOURCE_DIAGNOSTIC_NONE)
            {
                result = DLMS_ASSOCIATION_RESULT_PERMANENT_REJECTED;
                InvalidConnection(connectionInfo);
            }
            else if (m_Settings.GetAuthentication() > DLMS_AUTHENTICATION_LOW)
            {
                // If High authentication is used.
                result = DLMS_ASSOCIATION_RESULT_ACCEPTED;
                diagnostic = DLMS_SOURCE_DIAGNOSTIC_AUTHENTICATION_REQUIRED;
            }
            else
            {
                Connected(connectionInfo);
                m_Settings.SetConnected((DLMS_CONNECTION_STATE)(m_Settings.GetConnected() | DLMS_CONNECTION_STATE_DLMS));
            }
        }
    }
    m_Settings.SetDLMSVersion(6);
    // User identification is unsupported unless an application explicitly
    // selects a user during authentication. Never echo unused request fields.
    if (m_Settings.GetAuthentication() == DLMS_AUTHENTICATION_NONE) m_Settings.SetUserID(-1);
    if (m_Settings.GetAuthentication() > DLMS_AUTHENTICATION_LOW)
    {
        // If High authentication is used.
        if (!m_Settings.GetUseCustomChallenge())
        {
            CGXByteBuffer challenge;
            if ((ret = CGXSecure::GenerateChallenge(m_Settings.GetAuthentication(), challenge)) != 0)
            {
                return ret;
            }
            m_Settings.SetStoCChallenge(challenge);
        }
        if (m_Settings.GetUseLogicalNameReferencing())
        {
#ifndef DLMS_IGNORE_ASSOCIATION_LOGICAL_NAME
            unsigned char l[] = { 0,0,40,0,0,255 };
            CGXDLMSAssociationLogicalName* ln = (CGXDLMSAssociationLogicalName*)m_Settings.GetObjects().FindByLN(DLMS_OBJECT_TYPE_ASSOCIATION_LOGICAL_NAME, l);
            if (ln != NULL)
            {
                if (m_Settings.GetCipher() == NULL || m_Settings.GetCipher()->GetSecurity() == DLMS_SECURITY_NONE)
                {
                    ln->GetApplicationContextName().SetContextId(DLMS_APPLICATION_CONTEXT_NAME_LOGICAL_NAME);
                }
                else
                {
                    ln->GetApplicationContextName().SetContextId(DLMS_APPLICATION_CONTEXT_NAME_LOGICAL_NAME_WITH_CIPHERING);
                }
                ln->GetAuthenticationMechanismName().SetMechanismId(m_Settings.GetAuthentication());
                ln->SetAssociationStatus(DLMS_ASSOCIATION_STATUS_ASSOCIATION_PENDING);
            }
#endif //DLMS_IGNORE_ASSOCIATION_LOGICAL_NAME
        }
    }
    else
    {
#ifndef DLMS_IGNORE_ASSOCIATION_LOGICAL_NAME
        unsigned char l[] = { 0,0,40,0,0,255 };
        CGXDLMSAssociationLogicalName* ln = (CGXDLMSAssociationLogicalName*)m_Settings.GetObjects().FindByLN(DLMS_OBJECT_TYPE_ASSOCIATION_LOGICAL_NAME, l);
        if (ln != NULL)
        {
            if (m_Settings.GetCipher() == NULL || m_Settings.GetCipher()->GetSecurity() == DLMS_SECURITY_NONE)
            {
                ln->GetApplicationContextName().SetContextId(DLMS_APPLICATION_CONTEXT_NAME_LOGICAL_NAME);
            }
            else
            {
                ln->GetApplicationContextName().SetContextId(DLMS_APPLICATION_CONTEXT_NAME_LOGICAL_NAME_WITH_CIPHERING);
            }
            ln->GetAuthenticationMechanismName().SetMechanismId(m_Settings.GetAuthentication());
            ln->SetAssociationStatus(DLMS_ASSOCIATION_STATUS_ASSOCIATED);
        }
#endif //DLMS_IGNORE_ASSOCIATION_LOGICAL_NAME
    }
    if (CGXDLMS::UseHdlc(m_Settings.GetInterfaceType()))
    {
        m_ReplyData.Set(LLC_REPLY_BYTES, 3);
    }
    // A malformed xDLMS initiate requires a confirmed-service-error in AARE.
    if (result != DLMS_ASSOCIATION_RESULT_ACCEPTED && diagnostic == DLMS_SOURCE_DIAGNOSTIC_NO_REASON_GIVEN && error.GetSize() == 0) {
        error.SetUInt8(DLMS_COMMAND_CONFIRMED_SERVICE_ERROR);
        error.SetUInt8(DLMS_CONFIRMED_SERVICE_ERROR_INITIATE_ERROR);
        error.SetUInt8(DLMS_SERVICE_ERROR_INITIATE);
        error.SetUInt8(DLMS_INITIATE_OTHER);
    }
    // Generate AARE packet.
    return CGXAPDU::GenerateAARE(m_Settings, m_ReplyData, result, diagnostic, m_Settings.GetCipher(), &error, NULL);
}

/**
 * Parse SNRM Request. If server do not accept client empty byte array is
 * returned.
 *
 * @return Returns returned UA packet.
 */
int CGXDLMSServer::HandleSnrmRequest(
    CGXDLMSSettings& /*settings*/,
    CGXByteBuffer& data,
    CGXByteBuffer& reply)
{
    int ret;
    Reset(true);
    if ((ret = CGXDLMS::ParseSnrmUaResponse(data, &m_Settings.GetHdlcSettings())) != 0)
    {
        return ret;
    }
    reply.SetUInt8(0x81); // FromatID
    reply.SetUInt8(0x80); // GroupID
    reply.SetUInt8(0); // Length

#ifndef DLMS_IGNORE_IEC_HDLC_SETUP
    if (m_Hdlc != NULL)
    {
        //If client wants send larger HDLC frames what meter accepts.
        if (m_Settings.GetHdlcSettings().GetMaxInfoTX() > m_Hdlc->GetMaximumInfoLengthReceive())
        {
            m_Settings.GetHdlcSettings().SetMaxInfoTX(m_Hdlc->GetMaximumInfoLengthReceive());
        }
        //If client wants receive larger HDLC frames what meter accepts.
        if (m_Settings.GetHdlcSettings().GetMaxInfoRX() > m_Hdlc->GetMaximumInfoLengthTransmit())
        {
            m_Settings.GetHdlcSettings().SetMaxInfoRX(m_Hdlc->GetMaximumInfoLengthTransmit());
        }
        //If client asks higher window size what meter accepts.
        if (m_Settings.GetHdlcSettings().GetWindowSizeTX() > m_Hdlc->GetWindowSizeReceive())
        {
            m_Settings.GetHdlcSettings().SetWindowSizeTX(m_Hdlc->GetWindowSizeReceive());
        }
        //If client asks higher window size what meter accepts.
        if (m_Settings.GetHdlcSettings().GetWindowSizeRX() > m_Hdlc->GetWindowSizeTransmit())
        {
            m_Settings.GetHdlcSettings().SetWindowSizeRX(m_Hdlc->GetWindowSizeTransmit());
        }
    }
#endif //DLMS_IGNORE_IEC_HDLC_SETUP

    reply.SetUInt8(HDLC_INFO_MAX_INFO_TX);
    CGXDLMS::AppendHdlcParameter(reply, GetLimits().GetMaxInfoTX());

    reply.SetUInt8(HDLC_INFO_MAX_INFO_RX);
    CGXDLMS::AppendHdlcParameter(reply, GetLimits().GetMaxInfoRX());

    reply.SetUInt8(HDLC_INFO_WINDOW_SIZE_TX);
    reply.SetUInt8(4);
    reply.SetUInt32(m_Settings.GetHdlcSettings().GetWindowSizeTX());

    reply.SetUInt8(HDLC_INFO_WINDOW_SIZE_RX);
    reply.SetUInt8(4);
    reply.SetUInt32(m_Settings.GetHdlcSettings().GetWindowSizeRX());
    int len = reply.GetSize() - 3;
    reply.SetUInt8(2, len); // Length
    return ret;
}

/**
 * Generates disconnect request.
 *
 * @return Disconnect request.
 */
int GenerateDisconnectRequest(CGXDLMSSettings& settings, CGXByteBuffer& reply)
{
    if (settings.GetInterfaceType() == DLMS_INTERFACE_TYPE_WRAPPER)
    {
        reply.SetUInt8(0x63);
        reply.SetUInt8(0x0);
    }
    else
    {
        reply.SetUInt8(0x81); // FromatID
        reply.SetUInt8(0x80); // GroupID
        reply.SetUInt8(0); // Length

        reply.SetUInt8(HDLC_INFO_MAX_INFO_TX);
        CGXDLMS::AppendHdlcParameter(reply, settings.GetHdlcSettings().GetMaxInfoTX());

        reply.SetUInt8(HDLC_INFO_MAX_INFO_RX);
        CGXDLMS::AppendHdlcParameter(reply, settings.GetHdlcSettings().GetMaxInfoRX());

        reply.SetUInt8(HDLC_INFO_WINDOW_SIZE_TX);
        reply.SetUInt8(4);
        reply.SetUInt32(settings.GetHdlcSettings().GetWindowSizeTX());

        reply.SetUInt8(HDLC_INFO_WINDOW_SIZE_RX);
        reply.SetUInt8(4);
        reply.SetUInt32(settings.GetHdlcSettings().GetWindowSizeRX());
        int len = reply.GetSize() - 3;
        reply.SetUInt8(2, len); // Length.
    }
    return 0;
}

int CGXDLMSServer::ReportError(DLMS_COMMAND command, DLMS_ERROR_CODE error, CGXByteBuffer& reply)
{
    int ret;
    DLMS_COMMAND cmd;
    CGXByteBuffer data;
    switch (command)
    {
    case DLMS_COMMAND_READ_REQUEST:
        cmd = DLMS_COMMAND_READ_RESPONSE;
        break;
    case DLMS_COMMAND_WRITE_REQUEST:
        cmd = DLMS_COMMAND_WRITE_RESPONSE;
        break;
    case DLMS_COMMAND_GET_REQUEST:
        cmd = DLMS_COMMAND_GET_RESPONSE;
        break;
    case DLMS_COMMAND_SET_REQUEST:
        cmd = DLMS_COMMAND_SET_RESPONSE;
        break;
    case DLMS_COMMAND_METHOD_REQUEST:
        cmd = DLMS_COMMAND_METHOD_RESPONSE;
        break;
    default:
        // Return HW error and close connection.
        cmd = DLMS_COMMAND_NONE;
        break;
    }

    if (m_Settings.GetUseLogicalNameReferencing())
    {
        CGXDLMSLNParameters p(&m_Settings, 0, cmd, 1, NULL, NULL, error, m_Info.GetCipheredCommand());
        ret = CGXDLMS::GetLNPdu(p, data);
    }
    else
    {
        CGXByteBuffer bb;
        bb.SetUInt8(error);
        CGXDLMSSNParameters p(&m_Settings, cmd, 1, 1, NULL, &bb);
        ret = CGXDLMS::GetSNPdu(p, data);
    }
    if (ret == 0)
    {
        ret = FrameServerReply(m_Settings, command, 0, &data, reply);
    }
    return ret;
}

/**
    * Generate confirmed service error.
    *
    * @param service
    *            Confirmed service error.
    * @param type
    *            Service error.
    * @param code
    *            code
    * @return
    */
void CGXDLMSServer::GenerateConfirmedServiceError(
    DLMS_CONFIRMED_SERVICE_ERROR service,
    DLMS_SERVICE_ERROR type,
    unsigned char code, CGXByteBuffer& data)
{
    data.SetUInt8(DLMS_COMMAND_CONFIRMED_SERVICE_ERROR);
    data.SetUInt8(service);
    data.SetUInt8(type);
    data.SetUInt8(code);
}

unsigned short CGXDLMSServer::GetRowsToPdu(CGXDLMSProfileGeneric* pg)
{
    DLMS_DATA_TYPE dt;
    int rowsize = 0;
    // Count how many rows we can fit to one PDU.
    for (std::vector<std::pair<CGXDLMSObject*, CGXDLMSCaptureObject*> >::iterator it = pg->GetCaptureObjects().begin();
        it != pg->GetCaptureObjects().end(); ++it)
    {
        it->first->GetDataType(it->second->GetAttributeIndex(), dt);
        if (dt == DLMS_DATA_TYPE_OCTET_STRING)
        {
            it->first->GetUIDataType(it->second->GetAttributeIndex(), dt);
            if (dt == DLMS_DATA_TYPE_DATETIME)
            {
                rowsize += GXHelpers::GetDataTypeSize(DLMS_DATA_TYPE_DATETIME);
            }
            else if (dt == DLMS_DATA_TYPE_DATE)
            {
                rowsize += GXHelpers::GetDataTypeSize(DLMS_DATA_TYPE_DATE);
            }
            else if (dt == DLMS_DATA_TYPE_TIME)
            {
                rowsize += GXHelpers::GetDataTypeSize(DLMS_DATA_TYPE_TIME);
            }
        }
        else if (dt == DLMS_DATA_TYPE_NONE)
        {
            rowsize += 2;
        }
        else
        {
            rowsize += GXHelpers::GetDataTypeSize(dt);
        }
    }
    if (rowsize != 0)
    {
        return m_Settings.GetMaxPduSize() / rowsize;
    }
    return 0;
}

/**
* Handles release request.
*
* @param data
*            Received data.
* @param connectionInfo
*            Connection info.
*/
int CGXDLMSServer::HandleReleaseRequest(CGXByteBuffer& /*data*/)
{
    if (CGXDLMS::UseHdlc(m_Settings.GetInterfaceType()))
    {
        m_ReplyData.Set(LLC_REPLY_BYTES, 3);
    }
    CGXByteBuffer tmp;
    int ret = CGXAPDU::GetUserInformation(m_Settings, m_Settings.GetCipher(), tmp);
    if (ret != 0)
    {
        return ret;
    }
    m_ReplyData.SetUInt8(0x63);
    //Len.
    m_ReplyData.SetUInt8((unsigned char)(tmp.GetSize() + 7));
    m_ReplyData.SetUInt8(0x80);
    m_ReplyData.SetUInt8(0x01);
    m_ReplyData.SetUInt8(0x00);
    m_ReplyData.SetUInt8(0xBE);
    m_ReplyData.SetUInt8((unsigned char)(tmp.GetSize() + 2));
    m_ReplyData.SetUInt8(4);
    m_ReplyData.SetUInt8((unsigned char)tmp.GetSize());
    m_ReplyData.Set(&tmp, 0, tmp.GetSize());
    return 0;
}

int CGXDLMSServer::NextSignedBlock(CGXByteBuffer* ack)
{
    unsigned char control;
    unsigned short received = 0, acknowledged;
    unsigned long length;
    if (ack != NULL && (ack->GetUInt8(&control) || ack->GetUInt16(&received) ||
        ack->GetUInt16(&acknowledged) || acknowledged != m_SignedBlockNumber ||
        GXHelpers::GetObjectCount(*ack, length) || length != 0 || ack->Available()))
        return DLMS_ERROR_CODE_DATA_BLOCK_NUMBER_INVALID;
    if (m_Settings.GetMaxPduSize() <= 9 || m_SignedBlockNumber == 0xFFFF)
        return DLMS_ERROR_CODE_INVALID_PARAMETER;
    length = m_Settings.GetMaxPduSize() - 9;
    bool last = length >= m_SignedBlocks.Available();
    if (last)
        length = m_SignedBlocks.Available();
    m_ReplyData.Clear();
    if (CGXDLMS::UseHdlc(m_Settings.GetInterfaceType()))
        m_ReplyData.Set(LLC_REPLY_BYTES, 3);
    m_ReplyData.SetUInt8(DLMS_COMMAND_GENERAL_BLOCK_TRANSFER);
    m_ReplyData.SetUInt8(last ? 0x81 : 1);
    m_ReplyData.SetUInt16(++m_SignedBlockNumber);
    m_ReplyData.SetUInt16(received);
    GXHelpers::SetObjectCount(length, m_ReplyData);
    m_ReplyData.Set(&m_SignedBlocks, m_SignedBlocks.GetPosition(), length);
    if (last)
        m_SignedBlocks.Clear();
    return 0;
}

int CGXDLMSServer::HandleGeneralBlockTransfer(
    CGXServerReply& sr,
    CGXByteBuffer& data,
    unsigned char cipheredCommand)
{
    unsigned char bc;
    unsigned short blockNumber = 0, blockNumberAck = 0;
    if (!sr.IsStreaming())
    {
        unsigned long len;
        //BlockControl
        data.GetUInt8(&bc);
        //Block number.
        data.GetUInt16(&blockNumber);
        //Block number acknowledged.
        data.GetUInt16(&blockNumberAck);
        GXHelpers::GetObjectCount(data, len);
        if (len > data.Available())
        {
            GenerateConfirmedServiceError(
                DLMS_CONFIRMED_SERVICE_ERROR_INITIATE_ERROR,
                DLMS_SERVICE_ERROR_SERVICE,
                DLMS_SERVICE_UNSUPPORTED, m_ReplyData);
        }
    }
    if (m_Transaction != NULL)
    {
        if (m_Transaction->GetCommand() == DLMS_COMMAND_GET_REQUEST || m_Transaction->GetCommand() == DLMS_COMMAND_METHOD_REQUEST)
        {
            // Get request for next data block
            if (sr.GetCount() == 0)
            {
                m_Settings.SetBlockNumberAck(m_Settings.GetBlockNumberAck() + 1);
                sr.SetCount((bc & 0x3F));
            }
            CGXDLMSLNCommandHandler::GetRequestNextDataBlock(m_Settings, 0,
                this, data, &m_ReplyData, NULL, true, cipheredCommand);
            if (sr.GetCount() != 0)
            {
                sr.SetCount(sr.GetCount() - 1);
            }
            if (m_Transaction == NULL)
            {
                sr.SetCount(0);
            }
            //Save server GBT window size to settings because sr is lost.
            if (m_Settings.IsServer())
            {
                m_Settings.SetCount(sr.GetCount());
            }
        }
        else
        {
            m_Transaction->GetData().Set(&data);
            // Send ACK.
            unsigned char igonoreAck = (bc & 0x40) != 0 &&
                (blockNumberAck * m_Settings.GetGbtWindowSize()) + 1 > blockNumber;
            int windowSize = m_Settings.GetGbtWindowSize();
            int bn = m_Settings.GetBlockIndex();
            if ((bc & 0x80) != 0)
            {
                HandleCommand(m_Transaction->GetCommand(),
                    m_Transaction->GetData(), sr, cipheredCommand);
                delete m_Transaction;
                m_Transaction = NULL;
                igonoreAck = false;
                windowSize = 1;
            }
            if (igonoreAck)
            {
                return false;
            }
            m_ReplyData.SetUInt8(DLMS_COMMAND_GENERAL_BLOCK_TRANSFER);
            m_ReplyData.SetUInt8((0x80 | windowSize));
            m_Settings.SetBlockIndex(m_Settings.GetBlockIndex() + 1);
            m_ReplyData.SetUInt16(bn);
            m_ReplyData.SetUInt16(blockNumber);
            m_ReplyData.SetUInt8(0);
        }
    }
    else
    {
        data.GetUInt8(&bc);
        m_Transaction = new CGXDLMSLongTransaction((DLMS_COMMAND)bc, data);
        m_ReplyData.SetUInt8(DLMS_COMMAND_GENERAL_BLOCK_TRANSFER);
        m_ReplyData.SetUInt8((0x80 | m_Settings.GetGbtWindowSize()));
        m_ReplyData.SetUInt16(blockNumber);
        ++blockNumberAck;
        m_ReplyData.SetUInt16(blockNumberAck);
        m_ReplyData.SetUInt8(0);
    }
    return 0;
}

int CGXDLMSServer::HandleCommand(
    DLMS_COMMAND cmd,
    CGXByteBuffer& data,
    CGXServerReply& sr,
    unsigned char cipheredCommand)
{
    int ret = 0;
    unsigned char frame = 0;
    if (CGXDLMS::UseHdlc(m_Settings.GetInterfaceType()) && m_ReplyData.GetSize() != 0)
    {
        //Get next frame.
        frame = m_Settings.GetNextSend(false);
    }
    if (cmd != DLMS_COMMAND_NONE && cmd != DLMS_COMMAND_GENERAL_BLOCK_TRANSFER)
        m_SignedBlocks.Clear();
    CGXDLMSConnectionEventArgs& connectionInfo = sr.GetConnectionInfo();
    switch (cmd)
    {
    case DLMS_COMMAND_ACCESS_REQUEST:
        ret = CGXDLMSLNCommandHandler::HandleAccessRequest(m_Settings, this, data, &m_ReplyData, NULL, cipheredCommand);
        if (ret == 0 && m_ReplyData.GetSize() == 0)
        {
            return 0;
        }
        break;
    case DLMS_COMMAND_SET_REQUEST:
        ret = CGXDLMSLNCommandHandler::HandleSetRequest(m_Settings, this, data, &m_ReplyData, NULL, cipheredCommand);
        break;
    case DLMS_COMMAND_WRITE_REQUEST:
        if (m_Settings.GetUseLogicalNameReferencing())
        {
            if (CGXDLMS::UseHdlc(m_Settings.GetInterfaceType())) m_ReplyData.Set(LLC_REPLY_BYTES, 3);
            m_ReplyData.SetUInt8(DLMS_COMMAND_EXCEPTION_RESPONSE);
            m_ReplyData.SetUInt8(DLMS_EXCEPTION_STATE_ERROR_SERVICE_UNKNOWN);
            m_ReplyData.SetUInt8(DLMS_EXCEPTION_SERVICE_ERROR_SERVICE_NOT_SUPPORTED);
        }
        else ret = CGXDLMSSNCommandHandler::HandleWriteRequest(m_Settings, this, data, &m_ReplyData, NULL, cipheredCommand);
        break;
    case DLMS_COMMAND_GET_REQUEST:
        if (data.GetSize() != 0)
        {
            ret = CGXDLMSLNCommandHandler::HandleGetRequest(m_Settings, this, data, &m_ReplyData, NULL, cipheredCommand);
        }
        break;
    case DLMS_COMMAND_READ_REQUEST:
        if (m_Settings.GetUseLogicalNameReferencing())
        {
            if (CGXDLMS::UseHdlc(m_Settings.GetInterfaceType())) m_ReplyData.Set(LLC_REPLY_BYTES, 3);
            m_ReplyData.SetUInt8(DLMS_COMMAND_EXCEPTION_RESPONSE);
            m_ReplyData.SetUInt8(DLMS_EXCEPTION_STATE_ERROR_SERVICE_UNKNOWN);
            m_ReplyData.SetUInt8(DLMS_EXCEPTION_SERVICE_ERROR_SERVICE_NOT_SUPPORTED);
        }
        else ret = CGXDLMSSNCommandHandler::HandleReadRequest(m_Settings, this, data, &m_ReplyData, NULL, cipheredCommand);
        break;
    case DLMS_COMMAND_METHOD_REQUEST:
        ret = CGXDLMSLNCommandHandler::HandleMethodRequest(m_Settings, this, data, &m_ReplyData, &connectionInfo, NULL, cipheredCommand);
        break;
    case DLMS_COMMAND_SNRM:
        ret = HandleSnrmRequest(m_Settings, data, m_ReplyData);
        m_Settings.SetConnected(DLMS_CONNECTION_STATE_HDLC);
        frame = DLMS_COMMAND_UA;
        break;
    case DLMS_COMMAND_AARQ:
        ret = HandleAarqRequest(data, connectionInfo);
        break;
    case DLMS_COMMAND_RELEASE_REQUEST:
        ret = HandleReleaseRequest(data);
        m_Settings.SetConnected((DLMS_CONNECTION_STATE)(m_Settings.GetConnected() & ~DLMS_CONNECTION_STATE_DLMS));
        Disconnected(connectionInfo);
        break;
    case DLMS_COMMAND_DISCONNECT_REQUEST:
        ret = GenerateDisconnectRequest(m_Settings, m_ReplyData);
        if (m_Settings.GetConnected() > DLMS_CONNECTION_STATE_NONE)
        {
            if (m_Settings.GetConnected() == DLMS_CONNECTION_STATE_DLMS)
            {
                Disconnected(connectionInfo);
            }
            m_Settings.SetConnected(DLMS_CONNECTION_STATE_NONE);
        }
        m_Settings.SetConnected(DLMS_CONNECTION_STATE_NONE);
        Disconnected(connectionInfo);
        frame = DLMS_COMMAND_UA;
        break;
    case DLMS_COMMAND_GENERAL_BLOCK_TRANSFER:
        ret = m_SignedBlocks.Available() ? NextSignedBlock(&data) :
            HandleGeneralBlockTransfer(sr, data, m_Info.GetCipheredCommand());
        break;
    case DLMS_COMMAND_DISCOVER_REQUEST:
    {
        CGXDLMSPlcRegister reg;
        ret = m_Settings.GetPlcSettings().ParseDiscoverRequest(data, reg);
        if (ret != 0)
        {
            return ret;
        }
        bool newMeter = m_Settings.GetPlcSettings().GetMacSourceAddress() == DLMS_PLC_SOURCE_ADDRESS_NEW;
        return m_Settings.GetPlcSettings().DiscoverReport(
            m_Settings.GetPlcSettings().GetSystemTitle(), newMeter, sr.GetReply());
    }
    case DLMS_COMMAND_REGISTER_REQUEST:
        if ((ret = m_Settings.GetPlcSettings().ParseRegisterRequest(data)) != 0)
        {
            return ret;
        }
        return m_Settings.GetPlcSettings().DiscoverReport(
            m_Settings.GetPlcSettings().GetSystemTitle(), false, sr.GetReply());
    case DLMS_COMMAND_PING_REQUEST:
    {
        CGXByteBuffer& title = m_Settings.GetPlcSettings().GetSystemTitle();
        if (data.Available() != title.GetSize() || title.GetSize() == 0 ||
            memcmp(data.GetData() + data.GetPosition(), title.GetData(), title.GetSize()) != 0)
        {
            return DLMS_ERROR_CODE_INVALID_PARAMETER;
        }
        CGXByteBuffer payload;
        if (m_Settings.GetInterfaceType() == DLMS_INTERFACE_TYPE_PLC_HDLC)
        {
            payload.Set(LLC_REPLY_BYTES, 3);
        }
        payload.SetUInt8(DLMS_COMMAND_PING_RESPONSE);
        payload.Set(title.GetData(), title.GetSize());
        return CGXDLMS::GetMacFrame(m_Settings, 0x13, 0, &payload, sr.GetReply());
    }
    case DLMS_COMMAND_NONE:
        // Client wants to get next block.
        break;
    default:
        return DLMS_ERROR_CODE_INVALID_COMMAND;
        break;
    }
    if (ret == 0)
    {
        if ((cmd == DLMS_COMMAND_GET_REQUEST || cmd == DLMS_COMMAND_SET_REQUEST ||
            cmd == DLMS_COMMAND_METHOD_REQUEST || cmd == DLMS_COMMAND_ACCESS_REQUEST) &&
            (m_Settings.GetNegotiatedConformance() & DLMS_CONFORMANCE_GENERAL_BLOCK_TRANSFER))
        {
            unsigned long offset = CGXDLMS::UseHdlc(m_Settings.GetInterfaceType()) ? 3 : 0;
            if (m_ReplyData.GetSize() > offset + m_Settings.GetMaxPduSize() &&
                m_ReplyData.GetData()[offset] == DLMS_COMMAND_GENERAL_SIGNING)
            {
                m_SignedBlocks.Set(m_ReplyData.GetData() + offset, m_ReplyData.GetSize() - offset);
                m_SignedBlockNumber = 0;
                if ((ret = NextSignedBlock(NULL)) != 0)
                    return ret;
            }
        }
        CGXByteBuffer& reply = sr.GetReply();
        ret = FrameServerReply(m_Settings, cmd, frame, &m_ReplyData, reply);
    }
    if (cmd == DLMS_COMMAND_RELEASE_REQUEST && CGXDLMS::UseHdlc(m_Settings.GetInterfaceType())) {
        Reset(true);
        m_Settings.SetConnected(DLMS_CONNECTION_STATE_HDLC);
    }
    if (cmd == DLMS_COMMAND_DISCONNECT_REQUEST ||
        (m_Settings.GetInterfaceType() == DLMS_INTERFACE_TYPE_WRAPPER && cmd == DLMS_COMMAND_RELEASE_REQUEST))
    {
        Reset();
    }
    return ret;
}

int CGXDLMSServer::HandleRequest(
    CGXByteBuffer& data,
    CGXByteBuffer& reply)
{
    return HandleRequest(
        data.GetData() + data.GetPosition(),
        (unsigned short)(data.GetSize() - data.GetPosition()),
        reply);
}

int CGXDLMSServer::HandleRequest(
    CGXDLMSConnectionEventArgs& connectionInfo,
    CGXByteBuffer& data,
    CGXByteBuffer& reply)
{
    CGXServerReply sr(data);
    sr.SetConnectionInfo(connectionInfo);
    int ret = HandleRequest(sr);
    if (ret == 0)
    {
        reply.Set(&sr.GetReply());
    }
    return ret;
}

int CGXDLMSServer::HandleRequest(
    unsigned char* buff,
    unsigned short size,
    CGXByteBuffer& reply)
{
    CGXDLMSConnectionEventArgs connectionInfo;
    return HandleRequest(connectionInfo, buff, size, reply);
}

int CGXDLMSServer::HandleRequest(
    CGXDLMSConnectionEventArgs& connectionInfo,
    unsigned char* buff,
    unsigned short size,
    CGXByteBuffer& reply)
{
    CGXByteBuffer data;
    data.Set(buff, size);
    return HandleRequest(connectionInfo, data, reply);
}

int CGXDLMSServer::HandleRequest(
    CGXServerReply& sr)
{
    int ret;
    if (!sr.IsStreaming() && sr.GetData().GetSize() == 0)
    {
        return 0;
    }
    if (!m_Initialized)
    {
        //Server not Initialized.
        return DLMS_ERROR_CODE_NOT_INITIALIZED;
    }
#ifndef DLMS_IGNORE_IEC_HDLC_SETUP
    if (sr.GetData().GetSize() != 0 &&
        CGXDLMS::UseHdlc(m_Settings.GetInterfaceType()) &&
        m_Hdlc != NULL && m_Hdlc->GetInterCharachterTimeout() != 0)
    {
        unsigned long now = GXMonotonicMilliseconds();
        if (now - m_FrameReceived >= static_cast<unsigned long>(m_Hdlc->GetInterCharachterTimeout()))
        {
            m_ReceivedData.Clear();
        }
        m_FrameReceived = now;
    }
#endif //DLMS_IGNORE_IEC_HDLC_SETUP
    m_ReceivedData.Set(&sr.GetData());
    CGXByteBuffer& reply = sr.GetReply();
    bool first = m_Settings.GetServerAddress() == 0
        && m_Settings.GetClientAddress() == 0;
    if ((ret = CGXDLMS::GetData(m_Settings, m_ReceivedData, m_Info, NULL)) != 0)
    {
        if (ret == DLMS_ERROR_CODE_INVALID_FRAME_NUMBER && CGXDLMS::UseHdlc(m_Settings.GetInterfaceType())) {
            m_Info.Clear(); m_ReceivedData.Clear();
            return FrameServerReply(m_Settings, DLMS_COMMAND_NONE, DLMS_COMMAND_UNACCEPTABLE_FRAME, NULL, reply);
        }
        if (ret == DLMS_ERROR_CODE_REJECTED && CGXDLMS::UseHdlc(m_Settings.GetInterfaceType())) {
            m_Info.Clear(); m_ReceivedData.Clear();
            return FrameServerReply(m_Settings, DLMS_COMMAND_NONE, m_Settings.GetKeepAlive(), NULL, reply);
        }
        // Invalid encodings and checksums are discarded without changing link
        // mode. A failed protected frame has no authenticated request to answer.
        if (ret != DLMS_ERROR_CODE_FALSE) {
            m_Info.Clear(); m_ReceivedData.Clear(); return 0;
        }
        //If all data is not received yet.
        if (ret == DLMS_ERROR_CODE_FALSE)
        {
            ret = 0;
        }
        else
        {
            ret = FrameServerReply(m_Settings, DLMS_COMMAND_NONE, DLMS_COMMAND_UNACCEPTABLE_FRAME, NULL, reply);
            m_ReceivedData.SetSize(0);
        }
        return ret;
    }
    // If all data is not received yet.
    if (!m_Info.IsComplete())
    {
        return 0;
    }
    m_ReceivedData.Clear();
    if (m_Info.GetCommand() == DLMS_COMMAND_DISCONNECT_REQUEST && m_Settings.GetConnected() == DLMS_CONNECTION_STATE_NONE)
    {
        ret = FrameServerReply(m_Settings, DLMS_COMMAND_NONE, DLMS_COMMAND_DISCONNECT_MODE, NULL, reply);
        m_Info.Clear();
        return ret;
    }

    bool plcManagement = (m_Settings.GetInterfaceType() == DLMS_INTERFACE_TYPE_PLC ||
        m_Settings.GetInterfaceType() == DLMS_INTERFACE_TYPE_PLC_HDLC) &&
        (m_Info.GetCommand() == DLMS_COMMAND_DISCOVER_REQUEST ||
            m_Info.GetCommand() == DLMS_COMMAND_REGISTER_REQUEST ||
            m_Info.GetCommand() == DLMS_COMMAND_PING_REQUEST);
    if (!plcManagement && (first || m_Info.GetCommand() == DLMS_COMMAND_SNRM ||
        (m_Settings.GetInterfaceType() == DLMS_INTERFACE_TYPE_WRAPPER && m_Info.GetCommand() == DLMS_COMMAND_AARQ)))
    {
        // Check is data send to this server.
        if (!IsTarget(m_Settings.GetServerAddress(), m_Settings.GetClientAddress()))
        {
            m_Info.Clear();
            return 0;
        }
    }
    if (m_Settings.GetInterfaceType() == DLMS_INTERFACE_TYPE_HDLC &&
        (m_Settings.GetConnected() & DLMS_CONNECTION_STATE_HDLC) == 0 &&
        m_Info.GetCommand() != DLMS_COMMAND_SNRM && m_Info.GetCommand() != DLMS_COMMAND_DISCONNECT_REQUEST) {
        m_Info.Clear();
        return FrameServerReply(m_Settings, DLMS_COMMAND_NONE, DLMS_COMMAND_DISCONNECT_MODE, NULL, reply);
    }
    // If client want next frame.
    if ((m_Info.GetMoreData() & DLMS_DATA_REQUEST_TYPES_FRAME) == DLMS_DATA_REQUEST_TYPES_FRAME)
    {
        m_DataReceived = GXMonotonicMilliseconds();
        return FrameServerReply(m_Settings, DLMS_COMMAND_NONE, m_Settings.GetReceiverReady(), &m_ReplyData, reply);
    }
    // Update command if m_Transaction and next frame is asked.
#ifndef DLMS_IGNORE_PUSH_SETUP
    if (m_Info.GetCommand() == DLMS_COMMAND_DATA_NOTIFICATION_CONFIRM &&
        m_Info.GetMoreData() == DLMS_DATA_REQUEST_TYPES_NONE)
    {
        for (CGXDLMSObjectCollection::iterator it = GetItems().begin(); it != GetItems().end(); ++it)
            if ((*it)->GetObjectType() == DLMS_OBJECT_TYPE_PUSH_SETUP &&
                static_cast<CGXDLMSPushSetup*>(*it)->HandlePushConfirmation(m_Info)) break;
        m_Info.Clear();
        return 0;
    }
#endif
    if (m_Info.GetCommand() == DLMS_COMMAND_NONE)
    {
        if (m_Transaction != NULL)
        {
            m_Info.SetCommand(m_Transaction->GetCommand());
        }
        else if (m_ReplyData.GetSize() == 0)
        {
            m_DataReceived = GXMonotonicMilliseconds();
            return FrameServerReply(m_Settings, DLMS_COMMAND_NONE, m_Settings.GetKeepAlive(), NULL, reply);
        }
    }
    // Check inactivity time out.
#ifndef DLMS_IGNORE_IEC_HDLC_SETUP
    if (m_Hdlc != NULL && m_Hdlc->GetInactivityTimeout() != 0)
    {
        if (m_Info.GetCommand() != DLMS_COMMAND_SNRM)
        {
            unsigned long elapsed = (GXMonotonicMilliseconds() - m_DataReceived) / 1000UL;
            // If inactivity time out is elapsed.
            if (elapsed >= static_cast<unsigned long>(m_Hdlc->GetInactivityTimeout()))
            {
                Reset();
                m_DataReceived = 0;
                return 0;
            }
        }
    }
#endif //DLMS_IGNORE_IEC_HDLC_SETUP
#ifndef DLMS_IGNORE_TCP_UDP_SETUP
    if (m_Wrapper != NULL && m_Wrapper->GetInactivityTimeout() != 0)
    {
        if (m_Info.GetCommand() != DLMS_COMMAND_AARQ)
        {
            unsigned long elapsed = (GXMonotonicMilliseconds() - m_DataReceived) / 1000UL;
            // If inactivity time out is elapsed.
            if (elapsed >= static_cast<unsigned long>(m_Wrapper->GetInactivityTimeout()))
            {
                Reset();
                m_DataReceived = 0;
                return 0;
            }
        }
    }
#endif //DLMS_IGNORE_TCP_UDP_SETUP
    ret = HandleCommand(m_Info.GetCommand(), m_Info.GetData(), sr, m_Info.GetCipheredCommand());
    if (ret != 0)
    {
        if (m_Settings.GetInterfaceType() == DLMS_INTERFACE_TYPE_WRAPPER ||
            m_Info.GetCommand() == DLMS_COMMAND_ACCESS_REQUEST || m_Info.GetCommand() == DLMS_COMMAND_GET_REQUEST ||
            m_Info.GetCommand() == DLMS_COMMAND_SET_REQUEST || m_Info.GetCommand() == DLMS_COMMAND_METHOD_REQUEST) {
            m_ReplyData.Clear();
            if (CGXDLMS::UseHdlc(m_Settings.GetInterfaceType())) m_ReplyData.Set(LLC_REPLY_BYTES, 3);
            m_ReplyData.SetUInt8(DLMS_COMMAND_EXCEPTION_RESPONSE);
            m_ReplyData.SetUInt8(DLMS_EXCEPTION_STATE_ERROR_SERVICE_UNKNOWN);
            m_ReplyData.SetUInt8(DLMS_EXCEPTION_SERVICE_ERROR_SERVICE_NOT_SUPPORTED);
            ret = FrameServerReply(m_Settings, DLMS_COMMAND_NONE, 0, &m_ReplyData, reply);
        }
        else ret = FrameServerReply(m_Settings, DLMS_COMMAND_NONE, DLMS_COMMAND_UNACCEPTABLE_FRAME, NULL, reply);
        m_ReceivedData.SetSize(0);
    }
    m_Info.Clear();
    m_DataReceived = GXMonotonicMilliseconds();
    return ret;
}

DLMS_CONFORMANCE CGXDLMSServer::GetConformance()
{
    return m_Settings.GetProposedConformance();
}

void CGXDLMSServer::SetConformance(DLMS_CONFORMANCE value)
{
    m_Settings.SetProposedConformance(value);
}

int CGXDLMSServer::AddData(
    CGXDLMSObject* obj,
    unsigned char index,
    CGXByteBuffer& buff)
{
    int ret;
    DLMS_DATA_TYPE dt;
    CGXDLMSValueEventArg e(NULL, obj, index);
    if ((ret = obj->GetValue(m_Settings, e)) != 0)
    {
        return ret;
    }
    if ((ret = obj->GetDataType(index, dt)) != 0)
    {
        return ret;
    }
    if (dt == DLMS_DATA_TYPE_ARRAY)
    {
        buff.Set(e.GetValue().byteArr, e.GetValue().GetSize());
        return 0;
    }
    if (dt == DLMS_DATA_TYPE_NONE)
    {
        dt = e.GetValue().vt;
    }
    return GXHelpers::SetData(&m_Settings, buff, e.GetValue().vt, e.GetValue());
}

int CGXDLMSServer::GenerateDataNotificationMessages(
    struct tm* time,
    CGXByteBuffer& data,
    std::vector<CGXByteBuffer>& reply)
{
    int ret;
    if (GetUseLogicalNameReferencing())
    {
        CGXDLMSLNParameters p(&m_Settings, 0, DLMS_COMMAND_DATA_NOTIFICATION, 0, NULL, &data, 0xff, DLMS_COMMAND_NONE);
        p.SetTime(time);
        ret = CGXDLMS::GetLnMessages(p, reply);
    }
    else
    {
        CGXDLMSSNParameters p(&m_Settings, DLMS_COMMAND_DATA_NOTIFICATION, 1, 0, &data, NULL);
        ret = CGXDLMS::GetSnMessages(p, reply);
    }
    return ret;
}

int CGXDLMSServer::GenerateDataNotificationMessages(
    struct tm* date,
    std::vector<std::pair<CGXDLMSObject*, unsigned char> >& objects,
    std::vector<CGXByteBuffer>& reply)
{
    CGXByteBuffer buff;
    buff.SetUInt8(DLMS_DATA_TYPE_STRUCTURE);
    GXHelpers::SetObjectCount((unsigned long)objects.size(), buff);
    for (std::vector<std::pair<CGXDLMSObject*, unsigned char> >::iterator it = objects.begin(); it != objects.end(); ++it)
    {
        AddData(it->first, it->second, buff);
    }
    return GenerateDataNotificationMessages(date, buff, reply);
}

#ifndef DLMS_IGNORE_PUSH_SETUP
int CGXDLMSServer::RetryPush(CGXDLMSPushSetup* push, unsigned int timeoutSeconds, std::vector<CGXByteBuffer>& frames)
{
    return push ? push->ConfirmedFrames(m_Settings, NULL, NULL, timeoutSeconds, frames) : DLMS_ERROR_CODE_INVALID_PARAMETER;
}

int CGXDLMSServer::GeneratePushSetupMessages(
    struct tm* date,
    CGXDLMSPushSetup* push,
    std::vector<CGXByteBuffer>& reply)
{
    if (push == NULL)
    {
        return DLMS_ERROR_CODE_INVALID_PARAMETER;
    }
    CGXByteBuffer buff;
    buff.SetUInt8(DLMS_DATA_TYPE_STRUCTURE);
    GXHelpers::SetObjectCount((unsigned long)push->GetPushObjectList().size(), buff);
    for (std::vector<std::pair<CGXDLMSObject*, CGXDLMSCaptureObject> >::iterator it = push->GetPushObjectList().begin(); it != push->GetPushObjectList().end(); ++it)
    {
        AddData(it->first, it->second.GetAttributeIndex(), buff);
    }
    if (push->GetVersion() >= 2 && push->GetPushOperationMethod() == DLMS_PUSH_OPERATION_METHOD_CONFIRMED)
        return push->ConfirmedFrames(m_Settings, date, &buff, 0, reply);
    DLMS_SERVICE_CLASS previous = m_Settings.GetServiceClass();
    m_Settings.SetServiceClass(DLMS_SERVICE_CLASS_UN_CONFIRMED);
    int ret = GenerateDataNotificationMessages(date, buff, reply);
    m_Settings.SetServiceClass(previous);
    return ret;
}
#endif //DLMS_IGNORE_PUSH_SETUP

bool CGXDLMSServer::GetUseUtc2NormalTime()
{
    return m_Settings.GetUseUtc2NormalTime();
}

void CGXDLMSServer::SetUseUtc2NormalTime(bool value)
{
    m_Settings.SetUseUtc2NormalTime(value);
}

uint64_t CGXDLMSServer::GetExpectedInvocationCounter()
{
    return m_Settings.GetExpectedInvocationCounter();
}

void CGXDLMSServer::SetExpectedInvocationCounter(uint64_t value)
{
    m_Settings.SetExpectedInvocationCounter(value);
}

unsigned char CGXDLMSServer::GetExpectedSecurityPolicy()
{
    return m_Settings.GetExpectedSecurityPolicy();
}

void CGXDLMSServer::SetExpectedSecurityPolicy(unsigned char value)
{
    m_Settings.SetExpectedSecurityPolicy(value);
}

void CGXDLMSServer::SetExpectedSecuritySuite(unsigned char value)
{
    m_Settings.SetExpectedSecuritySuite(value);
}

unsigned char CGXDLMSServer::GetExpectedSecuritySuite()
{
    return m_Settings.GetExpectedSecuritySuite();
}

void CGXDLMSServer::SetDateTimeSkips(DATETIME_SKIPS value)
{
    m_Settings.SetDateTimeSkips(value);
}

DATETIME_SKIPS CGXDLMSServer::GetDateTimeSkips()
{
    return m_Settings.GetDateTimeSkips();
}

#include "../include/GXDLMSActionSchedule.h"
#include "../include/GXDLMSActivityCalendar.h"
#include "../include/GXDLMSSpecialDaysTable.h"
#include "../include/GXDLMSScriptTable.h"
#include "../include/GXDLMSAutoConnect.h"

namespace
{
    const unsigned long NoEvent = 0xFFFFFFFFUL;

    static void Earlier(unsigned long& next, unsigned long now, unsigned long delay)
    {
        if (delay < next - now)
        {
            next = now + delay;
        }
    }

    static int CompareSchedule(CGXDateTime& value, const tm& now, bool dateOnly = false)
    {
        tm& t = value.GetValue();
        int skip = value.GetSkip();
        int day = t.tm_mday;
        if (value.GetExtra() & (DATE_TIME_EXTRA_INFO_LAST_DAY | DATE_TIME_EXTRA_INFO_LAST_DAY2))
        {
            day = CGXDateTime::DaysInMonth(now.tm_year + 1900, (short)now.tm_mon);
            if (value.GetExtra() & DATE_TIME_EXTRA_INFO_LAST_DAY2)
            {
                --day;
            }
        }
        if (!(skip & DATETIME_SKIPS_YEAR) && t.tm_year != now.tm_year) return t.tm_year - now.tm_year;
        if (!(skip & DATETIME_SKIPS_MONTH) && t.tm_mon != now.tm_mon) return t.tm_mon - now.tm_mon;
        if (!(skip & DATETIME_SKIPS_DAY) && day != now.tm_mday) return day - now.tm_mday;
        if (dateOnly) return 0;
        if (!(skip & DATETIME_SKIPS_HOUR) && t.tm_hour != now.tm_hour) return t.tm_hour - now.tm_hour;
        if (!(skip & DATETIME_SKIPS_MINUTE) && t.tm_min != now.tm_min) return t.tm_min - now.tm_min;
        if (!(skip & DATETIME_SKIPS_SECOND)) return t.tm_sec - now.tm_sec;
        return 0;
    }

    static bool MeterTime(unsigned long seconds, tm& result)
    {
        time_t value = (time_t)seconds;
#ifdef _MSC_VER
        return gmtime_s(&result, &value) == 0;
#else
        return gmtime_r(&value, &result) != NULL;
#endif
    }

    // Advance whole days and minutes, never scan a long interval second by second.
    static void ScheduleNext(CGXDateTime& value, unsigned long now, unsigned long& next)
    {
        tm day;
        tm& t = value.GetValue();
        int skip = value.GetSkip();
        unsigned long at = now + 1;
        while (at < next && MeterTime(at, day))
        {
            if (!(skip & DATETIME_SKIPS_YEAR) && day.tm_year > t.tm_year) return;
            unsigned long midnight = at - at % 86400;
            if (CompareSchedule(value, day, true) == 0)
            {
                for (int h = day.tm_hour; h < 24; ++h)
                {
                    if (!(skip & DATETIME_SKIPS_HOUR) && h != t.tm_hour) continue;
                    for (int m = h == day.tm_hour ? day.tm_min : 0; m < 60; ++m)
                    {
                        if (!(skip & DATETIME_SKIPS_MINUTE) && m != t.tm_min) continue;
                        int first = h == day.tm_hour && m == day.tm_min ? day.tm_sec : 0;
                        int s = (skip & DATETIME_SKIPS_SECOND) ? first : t.tm_sec;
                        if (s >= first && s < 60)
                        {
                            Earlier(next, now, midnight + h * 3600 + m * 60 + s - now);
                            return;
                        }
                    }
                }
            }
            if (NoEvent - midnight <= 86400) return;
            at = midnight + 86400;
        }
    }

    typedef std::vector<std::pair<CGXDateTime, CGXDateTime> > Windows;

    static bool InWindow(Windows& windows, const tm& now, bool includeEnd)
    {
        for (size_t i = 0; i < windows.size(); ++i)
        {
            if (CompareSchedule(windows[i].first, now) <= 0 &&
                CompareSchedule(windows[i].second, now) >= (includeEnd ? 0 : 1)) return true;
        }
        return false;
    }

#ifndef DLMS_IGNORE_ACTIVITY_CALENDAR
    // Own the copies until all tables are ready. The temporary then releases
    // the old active tables while the passive calendar stays unchanged.
    static void ActivateCalendar(CGXDLMSActivityCalendar& calendar)
    {
        CGXDLMSActivityCalendar copy;
        std::vector<CGXDLMSSeasonProfile*>& seasons = calendar.GetSeasonProfilePassive();
        std::vector<CGXDLMSWeekProfile*>& weeks = calendar.GetWeekProfileTablePassive();
        std::vector<CGXDLMSDayProfile*>& days = calendar.GetDayProfileTablePassive();
        copy.GetSeasonProfileActive().reserve(seasons.size());
        copy.GetWeekProfileTableActive().reserve(weeks.size());
        copy.GetDayProfileTableActive().reserve(days.size());
        for (size_t i = 0; i < seasons.size(); ++i)
        {
            copy.GetSeasonProfileActive().push_back(new CGXDLMSSeasonProfile(*seasons[i]));
        }
        for (size_t i = 0; i < weeks.size(); ++i)
        {
            copy.GetWeekProfileTableActive().push_back(new CGXDLMSWeekProfile(*weeks[i]));
        }
        for (size_t i = 0; i < days.size(); ++i)
        {
            CGXDLMSDayProfile* day = new CGXDLMSDayProfile();
            copy.GetDayProfileTableActive().push_back(day);
            day->SetDayId(days[i]->GetDayId());
            std::vector<CGXDLMSDayProfileAction*>& actions = days[i]->GetDaySchedules();
            day->GetDaySchedules().reserve(actions.size());
            for (size_t j = 0; j < actions.size(); ++j)
            {
                day->GetDaySchedules().push_back(new CGXDLMSDayProfileAction(*actions[j]));
            }
        }
        calendar.SetCalendarNameActive(calendar.GetCalendarNamePassive());
        calendar.GetSeasonProfileActive().swap(copy.GetSeasonProfileActive());
        calendar.GetWeekProfileTableActive().swap(copy.GetWeekProfileTableActive());
        calendar.GetDayProfileTableActive().swap(copy.GetDayProfileTableActive());
    }

    static int CalendarDay(CGXDLMSObjectCollection& items, CGXDLMSActivityCalendar& calendar, const tm& now)
    {
#ifndef DLMS_IGNORE_SPECIAL_DAYS_TABLE
        for (size_t i = 0; i < items.size(); ++i)
        {
            if (items[i]->GetObjectType() != DLMS_OBJECT_TYPE_SPECIAL_DAYS_TABLE) continue;
            std::vector<CGXDLMSSpecialDay*>& days = static_cast<CGXDLMSSpecialDaysTable*>(items[i])->GetEntries();
            for (size_t j = 0; j < days.size(); ++j)
            {
                if (CompareSchedule(days[j]->GetDate(), now, true) == 0) return days[j]->GetDayId();
            }
        }
#endif
        std::vector<CGXDLMSSeasonProfile*>& seasons = calendar.GetSeasonProfileActive();
        CGXDLMSSeasonProfile* active = NULL;
        for (size_t i = 0; i < seasons.size(); ++i)
        {
            if ((seasons[i]->GetStart().GetSkip() & 0x77) == 0x77) continue;
            if (CompareSchedule(seasons[i]->GetStart(), now, true) <= 0) active = seasons[i];
        }
        if (seasons.empty()) return -1;
        if (!active) active = seasons.back();
        std::vector<CGXDLMSWeekProfile*>& weeks = calendar.GetWeekProfileTableActive();
        for (size_t i = 0; i < weeks.size(); ++i)
        {
            CGXDLMSWeekProfile& week = *weeks[i];
            if (week.GetName() == active->GetWeekName().ToString())
            {
                const int ids[] = { week.GetSunday(), week.GetMonday(), week.GetTuesday(),
                    week.GetWednesday(), week.GetThursday(), week.GetFriday(), week.GetSaturday() };
                return ids[now.tm_wday];
            }
        }
        return -1;
    }
#endif
}

int CGXDLMSServer::ScheduledAction(CGXDLMSObject* target, int index, bool action, CGXDLMSVariant value)
{
    CGXDLMSValueEventArg e(this, target, index);
    e.SetAction(action);
    std::vector<CGXDLMSValueEventArg*> args(1, &e);
    int ret = 0;
    if (action)
    {
        e.SetParameters(value);
        PreAction(args);
        if (!e.GetHandled() && !e.GetError())
        {
#ifndef DLMS_IGNORE_ACTIVITY_CALENDAR
            if (target->GetObjectType() == DLMS_OBJECT_TYPE_ACTIVITY_CALENDAR && index == 1)
            {
                ActivateCalendar(*static_cast<CGXDLMSActivityCalendar*>(target));
            }
            else
#endif
            {
                ret = target->Invoke(m_Settings, e);
            }
            PostAction(args);
        }
    }
    else
    {
        e.SetValue(value);
        PreWrite(args);
        if (!e.GetHandled() && !e.GetError())
        {
            ret = target->SetValue(m_Settings, e);
            PostWrite(args);
        }
    }
    return ret ? ret : e.GetError();
}

void CGXDLMSServer::ScheduledScript(std::string name, int selector, const tm& current)
{
#ifndef DLMS_IGNORE_SCRIPT_TABLE
    CGXDLMSScriptTable* table = static_cast<CGXDLMSScriptTable*>(
        GetItems().FindByLN(DLMS_OBJECT_TYPE_SCRIPT_TABLE, name));
    if (!table) return;
    for (size_t i = 0; i < table->GetScripts().size(); ++i)
    {
        CGXDLMSScript& script = *table->GetScripts()[i];
        if (script.GetID() != selector) continue;
        for (size_t j = 0; j < script.GetActions().size(); ++j)
        {
            CGXDLMSScriptAction& a = *script.GetActions()[j];
            std::string ln = a.GetLogicalName();
            CGXDLMSObject* target = GetItems().FindByLN(a.GetObjectType(), ln);
            if (!target) break;
#ifndef DLMS_IGNORE_PUSH_SETUP
            if (target->GetObjectType() == DLMS_OBJECT_TYPE_PUSH_SETUP)
            {
                Windows& windows = static_cast<CGXDLMSPushSetup*>(target)->GetCommunicationWindow();
                if (!windows.empty() && !InWindow(windows, current, false)) continue;
            }
#endif
            if (ScheduledAction(target, a.GetIndex(), a.GetType() == SCRIPT_ACTION_TYPE_EXECUTE,
                a.GetParameter()) != 0) break;
        }
    }
#endif
}

int CGXDLMSServer::Run(time_t now, unsigned long& delay)
{
    delay = ULONG_MAX;
    const unsigned long seconds = static_cast<unsigned long>(now);
    if (now < 0 || seconds >= NoEvent || static_cast<time_t>(seconds) != now) return DLMS_ERROR_CODE_INVALID_PARAMETER;
    unsigned long next = NoEvent;
    tm current;
    if (!MeterTime(seconds, current)) return DLMS_ERROR_CODE_INVALID_PARAMETER;
    CGXDLMSObjectCollection& items = GetItems();
#ifndef DLMS_IGNORE_PROFILE_GENERIC
    for (size_t i = 0; i < items.size(); ++i)
    {
        if (items[i]->GetObjectType() != DLMS_OBJECT_TYPE_PROFILE_GENERIC) continue;
        int period = static_cast<CGXDLMSProfileGeneric*>(items[i])->GetCapturePeriod();
        if (period > 0)
        {
            Earlier(next, seconds, period - seconds % period);
            if (seconds % period == 0) ScheduledAction(items[i], 2, true, CGXDLMSVariant());
        }
    }
#endif
#ifndef DLMS_IGNORE_ACTION_SCHEDULE
    for (size_t i = 0; i < items.size(); ++i)
    {
        if (items[i]->GetObjectType() != DLMS_OBJECT_TYPE_ACTION_SCHEDULE) continue;
        CGXDLMSActionSchedule& schedule = *static_cast<CGXDLMSActionSchedule*>(items[i]);
        std::vector<CGXDateTime>& times = schedule.GetExecutionTime();
        for (size_t j = 0; j < times.size(); ++j)
        {
            ScheduleNext(times[j], seconds, next);
            // Attribute numbers start at one. Reserve key zero for the last scheduled run.
            if (CompareSchedule(times[j], current) == 0 && schedule.m_ReadTimes[0] < now)
            {
                schedule.m_ReadTimes[0] = now;
                ScheduledScript(schedule.GetExecutedScriptLogicalName(), schedule.GetExecutedScriptSelector(), current);
            }
        }
    }
#endif
#ifndef DLMS_IGNORE_ACTIVITY_CALENDAR
    for (size_t i = 0; i < items.size(); ++i)
    {
        if (items[i]->GetObjectType() != DLMS_OBJECT_TYPE_ACTIVITY_CALENDAR) continue;
        CGXDLMSActivityCalendar& calendar = *static_cast<CGXDLMSActivityCalendar*>(items[i]);
        CGXDateTime& activation = calendar.GetTime();
        if ((activation.GetSkip() & 0x77) != 0x77)
        {
            ScheduleNext(activation, seconds, next);
            if (CompareSchedule(activation, current) == 0)
            {
                ScheduledAction(&calendar, 1, true, CGXDLMSVariant());
            }
        }
        int id = CalendarDay(items, calendar, current);
        std::vector<CGXDLMSDayProfile*>& days = calendar.GetDayProfileTableActive();
        for (size_t j = 0; j < days.size(); ++j)
        {
            std::vector<CGXDLMSDayProfileAction*>& actions = days[j]->GetDaySchedules();
            for (size_t k = 0; k < actions.size(); ++k)
            {
                CGXDLMSDayProfileAction& a = *actions[k];
                ScheduleNext(a.GetStartTime(), seconds, next);
                if (days[j]->GetDayId() == id && CompareSchedule(a.GetStartTime(), current) == 0)
                {
                    ScheduledScript(a.GetScriptLogicalName(), a.GetScriptSelector(), current);
                }
            }
        }
    }
#endif
#ifndef DLMS_IGNORE_AUTO_CONNECT
    for (size_t i = 0; i < items.size(); ++i)
    {
        if (items[i]->GetObjectType() != DLMS_OBJECT_TYPE_AUTO_CONNECT) continue;
        Windows& windows = static_cast<CGXDLMSAutoConnect*>(items[i])->GetCallingWindow();
        for (size_t j = 0; j < windows.size(); ++j)
        {
            ScheduleNext(windows[j].first, seconds, next);
        }
        if (InWindow(windows, current, true) && items[i]->m_ReadTimes[0] < now)
        {
            items[i]->m_ReadTimes[0] = now;
            ScheduledAction(items[i], 1, true, CGXDLMSVariant());
        }
    }
#endif
    if ((m_Settings.GetConnected() & DLMS_CONNECTION_STATE_DLMS) ||
        m_Settings.GetPreEstablishedSystemTitle().GetSize() != 0)
    {
        unsigned long timeout = 0;
#ifndef DLMS_IGNORE_IEC_HDLC_SETUP
        if (CGXDLMS::UseHdlc(m_Settings.GetInterfaceType()) && m_Hdlc)
        {
            timeout = m_Hdlc->GetInactivityTimeout();
        }
#endif
#ifndef DLMS_IGNORE_TCP_UDP_SETUP
        if (m_Settings.GetInterfaceType() == DLMS_INTERFACE_TYPE_WRAPPER && m_Wrapper)
        {
            timeout = m_Wrapper->GetInactivityTimeout();
        }
#endif
        if (timeout)
        {
            unsigned long elapsed = (GXMonotonicMilliseconds() - m_DataReceived) / 1000UL;
            if (elapsed >= timeout)
            {
                CGXDLMSConnectionEventArgs args;
                args.SetServerAddress(m_Settings.GetServerAddress());
                Disconnected(args);
                Reset();
            }
            else
            {
                Earlier(next, seconds, timeout - elapsed);
            }
        }
    }
    if (next != NoEvent) delay = next - seconds;
    return 0;
}
