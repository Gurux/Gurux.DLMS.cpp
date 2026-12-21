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

#ifndef GXDLMSCAPTUREOBJECT_H
#define GXDLMSCAPTUREOBJECT_H

#include "GXDLMSVariant.h"

class CGXDLMSCaptureObject
{
private:
    int m_AttributeIndex;
    int m_DataIndex;
    CGXDLMSVariant m_Restriction;
    CGXDLMSVariant m_Columns;

public:
    /*
     * Constructor.
     */
    CGXDLMSCaptureObject();
    /*
     * Constructor.
     */
    CGXDLMSCaptureObject(int attributeIndex, int dataIndex);

    /**
     Index of DLMS object in the profile generic table
    */
    int GetAttributeIndex();
    void SetAttributeIndex(int value);

    /**
     Data index of DLMS object in the profile generic table.
    */
    // A-XDR restriction_element and column_element for Compact Data v1 and Push Setup v3.
    CGXDLMSVariant& GetRestriction() { return m_Restriction; }
    CGXDLMSVariant& GetColumns() { return m_Columns; }
    int GetDataIndex();
    void SetDataIndex(int value);
};
#endif //GXDLMSCAPTUREOBJECT_H