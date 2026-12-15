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

#ifndef GXDLMSTRANSLATORMESSAGE_H
#define GXDLMSTRANSLATORMESSAGE_H

#include "GXIgnore.h"
#ifndef DLMS_IGNORE_XML_TRANSLATOR
#include "GXBytebuffer.h"
#include "enums.h"

/** @brief Owned input, XML output and decoded metadata for one transport message.
 * @note No I/O is performed. Instances are independent; serialize access to an
 * instance and its translator when accumulating fragmented messages.
 */
struct CGXDLMSTranslatorMessage
{
    /** @brief Owned receive bytes; position identifies the next message to translate. */
    CGXByteBuffer Message;
    /** @brief XML produced by the most recent successful translation. */
    std::string Xml;
    /** @brief Explicit transport framing; required for SMS or raw PDUs. */
    DLMS_INTERFACE_TYPE InterfaceType;
    /** @brief Decoded application command, or HDLC control command when no PDU exists. */
    DLMS_COMMAND Command;
    /** @brief Wire source address, or zero when absent in the transport. */
    unsigned long SourceAddress;
    /** @brief Wire destination address, or zero when absent in the transport. */
    unsigned long TargetAddress;
    /** @brief FRAME when additional transport fragments are required. */
    DLMS_DATA_REQUEST_TYPES MoreData;
    /** @brief Sender system title extracted from a general protected envelope. */
    CGXByteBuffer SystemTitle;
    /** @brief True after a complete transport message was decoded. */
    bool Complete;
    /** @brief Last DLMS decoder error; zero means success. */
    int Error;

    /** @brief Initialize an empty message with explicit framing.
     * @param type Receive transport, defaulting to HDLC.
     */
    explicit CGXDLMSTranslatorMessage(DLMS_INTERFACE_TYPE type = DLMS_INTERFACE_TYPE_HDLC) :
        InterfaceType(type), Command(DLMS_COMMAND_NONE), SourceAddress(0), TargetAddress(0),
        MoreData(DLMS_DATA_REQUEST_TYPES_NONE), Complete(false), Error(0)
    {
    }
};
#endif
#endif
