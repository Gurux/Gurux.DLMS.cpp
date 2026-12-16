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

#include "../include/GXDLMSCaptureTime.h"

CGXDLMSCaptureTime::CGXDLMSCaptureTime() :
    m_AttributeId(0)
{
    m_TimeStamp.SetSkip((DATETIME_SKIPS)0x3FF);
}

unsigned char CGXDLMSCaptureTime::GetAttributeId() const
{
    return m_AttributeId;
}

void CGXDLMSCaptureTime::SetAttributeId(unsigned char value)
{
    m_AttributeId = value;
}

const CGXDateTime& CGXDLMSCaptureTime::GetTimeStamp() const
{
    return m_TimeStamp;
}

void CGXDLMSCaptureTime::SetTimeStamp(const CGXDateTime& value)
{
    m_TimeStamp = value;
}

int CGXDLMSCaptureTime::ToVariant(CGXDLMSVariant& value)
{
    value.Clear();
    value.vt = DLMS_DATA_TYPE_STRUCTURE;
    value.Arr.resize(2);
    value.Arr[0] = m_AttributeId;
    value.Arr[1] = m_TimeStamp;
    return 0;
}
