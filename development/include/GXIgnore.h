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

#ifndef GXIGNORE_H
#define GXIGNORE_H

#ifdef  __cplusplus
extern "C" {
#endif

/////////////////////////////////////////////////////////////////////////////
// Uncomment defines to ignore non-needed parts
// to make stack smaller and faster.
/////////////////////////////////////////////////////////////////////////////
// #define DLMS_IGNORE_HDLC
// #define DLMS_IGNORE_WRAPPER
// #define DLMS_IGNORE_HIGH_SHA256
// #define DLMS_IGNORE_HIGH_SHA1
// #define DLMS_IGNORE_HIGH_MD5
// #define DLMS_IGNORE_AES
// #define DLMS_IGNORE_HIGH_GMAC
// #define DLMS_IGNORE_DATA
// #define DLMS_IGNORE_REGISTER
// #define DLMS_IGNORE_EXTENDED_REGISTER
// #define DLMS_IGNORE_DEMAND_REGISTER
// #define DLMS_IGNORE_REGISTER_ACTIVATION
// #define DLMS_IGNORE_PROFILE_GENERIC
// #define DLMS_IGNORE_CLOCK
// #define DLMS_IGNORE_SCRIPT_TABLE
// #define DLMS_IGNORE_SCHEDULE
// #define DLMS_IGNORE_SPECIAL_DAYS_TABLE
// #define DLMS_IGNORE_ASSOCIATION_SHORT_NAME
// #define DLMS_IGNORE_ASSOCIATION_LOGICAL_NAME
// #define DLMS_IGNORE_SAP_ASSIGNMENT
// #define DLMS_IGNORE_IMAGE_TRANSFER
// #define DLMS_IGNORE_IEC_LOCAL_PORT_SETUP
// #define DLMS_IGNORE_ACTIVITY_CALENDAR
// #define DLMS_IGNORE_REGISTER_MONITOR
// #define DLMS_IGNORE_ACTION_SCHEDULE
// #define DLMS_IGNORE_IEC_HDLC_SETUP
// #define DLMS_IGNORE_IEC_TWISTED_PAIR_SETUP
// #define DLMS_IGNORE_MBUS_SLAVE_PORT_SETUP
// #define DLMS_IGNORE_UTILITY_TABLES
// #define DLMS_IGNORE_MODEM_CONFIGURATION
// #define DLMS_IGNORE_AUTO_ANSWER
// #define DLMS_IGNORE_AUTO_CONNECT
// #define DLMS_IGNORE_TCP_UDP_SETUP
// #define DLMS_IGNORE_IP4_SETUP
// #define DLMS_IGNORE_IP6_SETUP
// #define DLMS_IGNORE_MAC_ADDRESS_SETUP
// #define DLMS_IGNORE_PPP_SETUP
// #define DLMS_IGNORE_GPRS_SETUP
// #define DLMS_IGNORE_SMTP_SETUP
// #define DLMS_IGNORE_GSM_DIAGNOSTIC
// #define DLMS_IGNORE_REGISTER_TABLE
// #define DLMS_IGNORE_STATUS_MAPPING
// #define DLMS_IGNORE_SECURITY_SETUP
// #define DLMS_IGNORE_DISCONNECT_CONTROL
// #define DLMS_IGNORE_LIMITER
// #define DLMS_IGNORE_MBUS_CLIENT
// #define DLMS_IGNORE_PUSH_SETUP
// #define DLMS_IGNORE_MESSAGE_HANDLER
// #define DLMS_IGNORE_PARAMETER_MONITOR
// #define DLMS_IGNORE_WIRELESS_MODE_Q_CHANNEL
// #define DLMS_IGNORE_MBUS_MASTER_PORT_SETUP
// #define DLMS_IGNORE_ZIG_BEE_SAS_STARTUP
// #define DLMS_IGNORE_ZIG_BEE_SAS_JOIN
// #define DLMS_IGNORE_ZIG_BEE_SAS_APS_FRAGMENTATION
// #define DLMS_IGNORE_ZIG_BEE_NETWORK_CONTROL
// #define DLMS_IGNORE_DATA_PROTECTION
// #define DLMS_IGNORE_ACCOUNT
// #define DLMS_IGNORE_CREDIT
// #define DLMS_IGNORE_CHARGE
// #define DLMS_IGNORE_TOKEN_GATEWAY
// #define DLMS_IGNORE_COMPACT_DATA
// #define DLMS_ITALIAN_STANDARD
// #define DLMS_IGNORE_LLC_SSCS_SETUP
// #define DLMS_IGNORE_PRIME_NB_OFDM_PLC_PHYSICAL_LAYER_COUNTERS
// #define DLMS_IGNORE_PRIME_NB_OFDM_PLC_MAC_SETUP
// #define DLMS_IGNORE_PRIME_NB_OFDM_PLC_MAC_FUNCTIONAL_PARAMETERS
// #define DLMS_IGNORE_PRIME_NB_OFDM_PLC_MAC_COUNTERS
// #define DLMS_IGNORE_PRIME_NB_OFDM_PLC_MAC_NETWORK_ADMINISTRATION_DATA
// #define DLMS_IGNORE_PRIME_NB_OFDM_PLC_APPLICATIONS_IDENTIFICATION
// #define DLMS_IGNORE_IEC_8802_LLC_TYPE1_SETUP
// #define DLMS_IGNORE_IEC_8802_LLC_TYPE2_SETUP
// #define DLMS_IGNORE_IEC_8802_LLC_TYPE3_SETUP
// #define DLMS_IGNORE_SFSK_REPORTING_SYSTEM_LIST
// #define DLMS_IGNORE_SFSK_MAC_SYNCHRONIZATION_TIMEOUTS
// #define DLMS_IGNORE_SFSK_MAC_COUNTERS
// #define DLMS_IGNORE_ARRAY_MANAGER
// #define DLMS_IGNORE_ATTESTATION
// #define DLMS_IGNORE_COAP_DIAGNOSTIC
// #define DLMS_IGNORE_COAP_SETUP
// #define DLMS_IGNORE_FUNCTION_CONTROL
// #define DLMS_IGNORE_G3_PLC_6LO_WPAN
// #define DLMS_IGNORE_G3_PLC_HYBRID_6LOWPAN_ADAPTATION_LAYER_SETUP
// #define DLMS_IGNORE_G3_PLC_HYBRID_RF_MAC_LAYER_COUNTERS
// #define DLMS_IGNORE_G3_PLC_HYBRID_RF_MAC_SETUP

/** Disable PLC transport and management operations; retain existing class ABI. */
// #define DLMS_IGNORE_PLC
// #define DLMS_IGNORE_G3_PLC_MAC_LAYER_COUNTERS
// #define DLMS_IGNORE_G3_PLC_MAC_SETUP
// #define DLMS_IGNORE_HS_PLC_CPAS_SETUP
// #define DLMS_IGNORE_HS_PLC_HDLC_SSAS_SETUP
// #define DLMS_IGNORE_HS_PLC_IP_SSAS_SETUP
// #define DLMS_IGNORE_HS_PLC_MAC_SETUP
// #define DLMS_IGNORE_IEC_61334_4_32_LLC_SETUP
// #define DLMS_IGNORE_IEC_62055_41_ATTRIBUTES
// #define DLMS_IGNORE_ISO_IEC_14908_DIAGNOSTIC
// #define DLMS_IGNORE_ISO_IEC_14908_IDENTIFICATION
// #define DLMS_IGNORE_ISO_IEC_14908_PROTOCOL_SETUP
// #define DLMS_IGNORE_ISO_IEC_14908_STATUS
// #define DLMS_IGNORE_LORA_WAN_DIAGNOSTIC
// #define DLMS_IGNORE_LORA_WAN_SETUP
// #define DLMS_IGNORE_LTE_MONITORING
// #define DLMS_IGNORE_MBUS_DIAGNOSTIC
// #define DLMS_IGNORE_MBUS_PORT_SETUP
// #define DLMS_IGNORE_MEASUREMENT_DATA_MONITORING
// #define DLMS_IGNORE_MPL_DIAGNOSTIC
// #define DLMS_IGNORE_RPL_DIAGNOSTIC
// #define DLMS_IGNORE_SCHC_LPWAN_DIAGNOSTIC
// #define DLMS_IGNORE_SCHC_LPWAN_SETUP
// #define DLMS_IGNORE_SENSOR_MANAGER
// #define DLMS_IGNORE_WI_SUN_DIAGNOSTIC
// #define DLMS_IGNORE_WI_SUN_SETUP
// #define DLMS_IGNORE_ZIG_BEE_TUNNEL_SETUP

// #define DLMS_IGNORE_TARIFF_PLAN
// #define DLMS_IGNORE_XML_TRANSLATOR

// Electricity OBIS codes are ignored.
// #define DLMS_IGNORE_OBIS_ELECTRICITY
// Gas OBIS codes are ignored.
// #define DLMS_IGNORE_OBIS_GAS

#ifdef  __cplusplus
}
#endif

#endif //GXIGNORE_H
