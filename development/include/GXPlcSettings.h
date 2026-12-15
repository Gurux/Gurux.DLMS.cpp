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

#ifndef GXSETTINGS_H
#define GXSETTINGS_H

#include <vector>
#include "enums.h"
#include "GXBytebuffer.h"
#include "GXDLMSPlcRegister.h"
#include "GXDLMSPlcMeterInfo.h"

class CGXDLMSSettings;

/** @brief S-FSK PLC and PLC-HDLC addressing and management messages.
 * @note Settings are borrowed from the owning session, which must outlive this
 * instance. Buffers/titles belong to this instance unless passed by the caller.
 * Calls perform no transport I/O; the application sends returned frames.
 * Serialize all access to a session. System titles contain six bytes for PLC
 * and eight for PLC-HDLC. DLMS_IGNORE_PLC disables operations without changing
 * the existing class layout. */
class CGXPlcSettings
{
    CGXByteBuffer m_SystemTitle;
    CGXDLMSSettings* m_Settings;

    /**
     * Initial credit (IC) tells how many times the frame must be repeated.
     * Maximum value is 7.
     */
    unsigned char m_InitialCredit;
    /**
     * The current credit (CC) initial value equal to IC and automatically
     * decremented by the MAC layer after each repetition. Maximum value is 7.
     */
    unsigned char m_CurrentCredit;

    /**
     * Delta credit (DC) is used by the system management application entity
     * (SMAE) of the Client for credit management, while it has no meaning for a
     * Server or a REPEATER. It represents the difference(IC-CC) of the last
     * communication originated by the system identified by the DA address to
     * the system identified by the SA address. Maximum value is 3.
     */
    unsigned char m_DeltaCredit;
    /**
     * Source MAC address.
     */
    uint16_t m_MacSourceAddress;
    /**
     * Destination MAC address.
     */
    uint16_t m_MacDestinationAddress;
    /**
     * Response probability.
     */
    unsigned char m_ResponseProbability;
    /**
     * Allowed time slots.
     */
    uint16_t m_AllowedTimeSlots;
    /**
     * Server saves client system title.
     */
    CGXByteBuffer m_ClientSystemTitle;

public:
    /**
     * Initial credit (IC) tells how many times the frame must be
     *         repeated. Maximum value is 7.
     */
    unsigned char GetInitialCredit();
    void SetInitialCredit(unsigned char value);

    /**
     * The current credit (CC) initial value equal to IC and
     *         automatically decremented by the MAC layer after each repetition.
     *         Maximum value is 7.
     */
    unsigned char GetCurrentCredit();
    void SetCurrentCredit(unsigned char value);

    /**
     * Delta credit (DC) value.
     */
    unsigned char GetDeltaCredit();
    void SetDeltaCredit(unsigned char value);

    /**
     * IEC 61334-4-32 LLC uses 6 bytes long system title. IEC 61334-5-1
     *         uses 8 bytes long system title so we can use the default one.
     */
    CGXByteBuffer& GetSystemTitle();
    void SetSystemTitle(CGXByteBuffer& value);

    /**
     * Source MAC address.
     */
    uint16_t GetMacSourceAddress();
    void SetMacSourceAddress(uint16_t value);

    /**
     * Destination MAC address.
     */
    uint16_t GetMacDestinationAddress();
    void SetMacDestinationAddress(uint16_t value);

    /**
     * Response probability.
     */
    unsigned char GetResponseProbability();
    void SetResponseProbability(unsigned char value);

    /**
     * Allowed time slots.
     */
    uint16_t GetAllowedTimeSlots();
    void SetAllowedTimeSlots(uint16_t value);

    /**
     * Server saves client system title.
     */
    CGXByteBuffer& GetClientSystemTitle();
    void SetClientSystemTitle(CGXByteBuffer& value);

    /** @brief Restores role/transport MAC addresses, credits and discovery slot defaults. */
    void Reset();

    /** @brief Attaches to a borrowed owning session; NULL permits defaults only.
     * @param settings Session which outlives this instance; management rejects NULL. */
    CGXPlcSettings(CGXDLMSSettings* settings);

    /** @brief Builds a broadcast discovery request, restoring addressing and credits.
     * @param data Receives one complete MAC frame; previous contents are replaced.
     * @return Zero, a DLMS validation/encoding error, or NOT_IMPLEMENTED when disabled. */
    int DiscoverRequest(CGXByteBuffer& data);

    /** @brief Builds a discovery report for this endpoint.
     * @param systemTitle Six-byte PLC or eight-byte PLC-HDLC title; disjoint from data.
     * @param newMeter Selects the raw PLC alarm descriptor for a new meter.
     * @param data Receives one complete MAC frame; previous contents are replaced.
     * @return Zero or a DLMS validation/encoding error. Addressing is restored. */
    int DiscoverReport(CGXByteBuffer& systemTitle, bool newMeter, CGXByteBuffer& data);

    /** @brief Appends decoded discovery records after validating the complete list.
     * @param value Count-prefixed payload following DISCOVER_REPORT; consumed on success.
     * @param sa Reporting endpoint's twelve-bit source MAC address.
     * @param da Destination MAC address reported in the received frame.
     * @param list Caller-owned meter records; unchanged on malformed/truncated input.
     * @return Zero or a DLMS decoding error. Input position is restored on failure. */
    int ParseDiscover(CGXByteBuffer& value, uint16_t sa, uint16_t da, std::vector<CGXDLMSPlcMeterInfo>& list);

    /** @brief Builds one registration assignment using the current source MAC address.
     * @param initiatorSystemTitle Active initiator title, six or eight bytes by transport.
     * @param systemTitle Assigned endpoint title, the same length as the initiator title.
     * @param data Receives a complete MAC frame; must be disjoint from both titles.
     * @return Zero or a DLMS validation/encoding error. Temporary addressing is restored. */
    int RegisterRequest(CGXByteBuffer& initiatorSystemTitle, CGXByteBuffer& systemTitle, CGXByteBuffer& data);

    /** @brief Applies a fully validated registration list and remembers the initiator.
     * @param value Payload after REGISTER_REQUEST; consumed only on success.
     * @return Zero or a DLMS decoding error. Truncated/invalid lists leave state unchanged.
     * @note As in the C reference, the last assignment supplies this endpoint's title/address. */
    int ParseRegisterRequest(CGXByteBuffer& value);

    /** @brief Decodes the five-byte discovery request body.
     * @param data Payload after DISCOVER_REQUEST; consumed only on success.
     * @param reg Receives response probability, time slots and credit options atomically.
     * @return Zero or a DLMS decoding/validation error. */
    int ParseDiscoverRequest(CGXByteBuffer& data, CGXDLMSPlcRegister& reg);

    /** @brief Builds a ping request without sending it.
     * @param systemTitle Six-byte PLC or eight-byte PLC-HDLC target title.
     * @param data Receives a complete MAC frame; must be disjoint from systemTitle.
     * @return Zero or a DLMS validation/encoding error. */
    int PingRequest(CGXByteBuffer& systemTitle, CGXByteBuffer& data);

    /** @brief Copies the system title from a ping response.
     * @param data Received payload, optionally prefixed by PING_RESPONSE; consumed on success.
     * @param value Receives a title copy; must be disjoint from data.
     * @return Zero or a DLMS decoding/validation error. Input/output survive invalid input. */
    int ParsePing(CGXByteBuffer& data, CGXByteBuffer& value);

    /** @brief Builds the C reference's repeater-call request with default slot options.
     * @param data Receives a complete MAC frame; previous contents are replaced.
     * @return Zero or a DLMS validation/encoding error. The host performs transport I/O. */
    int RepeaterCallRequest(CGXByteBuffer& data);
};

#endif //GXSETTINGS_H
