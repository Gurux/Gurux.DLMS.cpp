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

#ifndef GXDLMSCAPTURETIME_H
#define GXDLMSCAPTURETIME_H

#include "GXDLMSVariant.h"

class CGXDLMSCaptureTime
{
    unsigned char m_AttributeId;
    CGXDateTime m_TimeStamp;

public:
    CGXDLMSCaptureTime();

    unsigned char GetAttributeId() const;
    void SetAttributeId(unsigned char value);

    const CGXDateTime& GetTimeStamp() const;
    void SetTimeStamp(const CGXDateTime& value);

    /** Convert the named fields to a COSEM structure in attribute order. */
    int ToVariant(CGXDLMSVariant& value);
};

#endif
