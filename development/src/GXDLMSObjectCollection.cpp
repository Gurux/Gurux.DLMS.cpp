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

#include <errno.h>
#include <stdio.h>
#include "../include/GXDLMSObjectCollection.h"
#include "../include/GXDLMSConverter.h"

#include "../include/GXXmlWriter.h"
#include "../include/GXXmlReader.h"
#include "../include/GXDLMSData.h"
#include "../include/GXDLMSRegister.h"
#include "../include/GXDLMSClock.h"
#include <sstream>
#include <cstdlib>
#include <iomanip>
#include <locale>
#include "../include/GXDLMSObjectFactory.h"

CGXDLMSObjectCollection::~CGXDLMSObjectCollection()
{
}

CGXDLMSObject* CGXDLMSObjectCollection::FindByLN(DLMS_OBJECT_TYPE type, std::string& ln)
{
    unsigned char tmp[6];
    GXHelpers::SetLogicalName(ln.c_str(), tmp);
    for (CGXDLMSObjectCollection::iterator it = this->begin(); it != end(); ++it)
    {
        if ((type == DLMS_OBJECT_TYPE_ALL || (*it)->GetObjectType() == type))
        {
            if (memcmp(tmp, (*it)->m_LN, 6) == 0)
            {
                return *it;
            }
        }
    }
    return NULL;
}

CGXDLMSObject* CGXDLMSObjectCollection::FindByLN(DLMS_OBJECT_TYPE type, unsigned char ln[6])
{
    for (CGXDLMSObjectCollection::iterator it = this->begin(); it != end(); ++it)
    {
        if (type == DLMS_OBJECT_TYPE_ALL || (*it)->GetObjectType() == type)
        {
            if (memcmp(ln, (*it)->m_LN, 6) == 0)
            {
                return *it;
            }
        }
    }
    return NULL;
}

CGXDLMSObject* CGXDLMSObjectCollection::FindBySN(unsigned short sn)
{
    for (CGXDLMSObjectCollection::iterator it = begin(); it != end(); ++it)
    {
        if ((*it)->GetShortName() == sn)
        {
            return *it;
        }
    }
    return NULL;
}

void CGXDLMSObjectCollection::GetObjects(DLMS_OBJECT_TYPE type, CGXDLMSObjectCollection& items)
{
    for (CGXDLMSObjectCollection::iterator it = begin(); it != end(); ++it)
    {
        if ((*it)->GetObjectType() == type)
        {
            items.push_back(*it);
        }
    }
}

void CGXDLMSObjectCollection::push_back(CGXDLMSObject* item)
{
    std::vector<CGXDLMSObject*>::push_back(item);
}

void CGXDLMSObjectCollection::Free()
{
    m_XmlFields.clear();
    for (CGXDLMSObjectCollection::iterator it = begin(); it != end(); ++it)
    {
        delete (*it);
    }
    std::vector<CGXDLMSObject*>::clear();
}

std::string CGXDLMSObjectCollection::ToString()
{
    std::stringstream sb;
    sb << '[';
    bool empty = true;
    for (CGXDLMSObjectCollection::iterator it = begin(); it != end(); ++it)
    {
        if (!empty)
        {
            sb << ", ";
        }
        empty = false;
        std::string str = (*it)->GetName().ToString();
        sb.write(str.c_str(), str.size());
    }
    sb << ']';
    return sb.str();
}

int CGXDLMSObjectCollection::Save(const char* fileName)
{
    CGXXmlWriterSettings settings;
    return Save(fileName, settings);
}

int CGXDLMSObjectCollection::Save(const char* fileName, CGXXmlWriterSettings& settings)
{
    int ret;
    std::string ln;
#if defined(_WIN32) || defined(_WIN64)//Windows
    FILE* f = NULL;
    if (fopen_s(&f, fileName, "w") != 0)
    {
        return errno;
    }
#else
    FILE* f = fopen(fileName, "w");
    if (f == NULL)
    {
        return errno;
    }
#endif
    CGXXmlWriter writer(f, settings.GetSkipDefaults());
    if ((ret = writer.WriteStartDocument()) == 0 &&
        (ret = writer.WriteStartElement("Objects")) == 0)
    {
        for (CGXDLMSObjectCollection::iterator it = begin(); it != end(); ++it)
        {
            std::map<CGXDLMSObject*, XmlFields>::iterator saved = m_XmlFields.find(*it);
            XmlFields* fields = saved == m_XmlFields.end() ? NULL : &saved->second;
            const char* name = fields ? fields->name.c_str() : CGXDLMSConverter::ToString((*it)->GetObjectType());
            if ((ret = writer.WriteStartElement(name)) != 0)
            {
                break;
            }
            // Add SN
            if ((*it)->GetShortName() != 0)
            {
                if ((ret = writer.WriteElementString("SN", (*it)->GetShortName())) != 0)
                {
                    break;
                }
            }
            // Add LN
            (*it)->GetLogicalName(ln);
            if ((ret = writer.WriteElementString("LN", ln)) != 0)
            {
                break;
            }
            // Add Version
            if ((*it)->GetVersion() != 0)
            {
                if ((ret = writer.WriteElementString("Version", (*it)->GetVersion())) != 0)
                {
                    break;
                }
            }
            // Add description if given.
            std::string& d = (*it)->GetDescription();
            if (!d.empty())
            {
                if ((ret = writer.WriteElementString("Description", d)) != 0)
                {
                    break;
                }
            }
            if (fields && !fields->access.empty())
                fputs(fields->access.c_str(), f);
            if (settings.GetValues())
            {
                // Do not replace unmodelled fields with factory defaults on export.
                // Changes to the native object take precedence over retained XML.
                std::vector<std::string> current;
                if (fields && !fields->extra.empty())
                    (*it)->GetValues(current);
                if (fields && !fields->extra.empty() && fields->initial == current)
                    fputs(fields->extra.c_str(), f);
                else if ((ret = writer.Save(*it)) != 0)
                {
                    break;
                }
            }
            // Close object.
            if ((ret = writer.WriteEndElement()) != 0)
            {
                break;
            }
        }
        if (ret == 0)
        {
            if ((ret = writer.WriteEndElement()) != 0 ||
                (ret = writer.WriteEndDocument()) != 0)
            {

            }
        }
    }
    if (f != NULL)
    {
        fclose(f);
    }
    return ret;
}

int CGXDLMSObjectCollection::Load(const char* fileName)
{
    int ret = 0;
    CGXDLMSObject* obj = NULL;
    std::string  target;
    DLMS_OBJECT_TYPE type = DLMS_OBJECT_TYPE_NONE;
#if defined(_WIN32) || defined(_WIN64)//Windows
    FILE* f = NULL;
    if (fopen_s(&f, fileName, "r") != 0)
    {
        return errno;
    }
#else
    FILE* f = fopen(fileName, "r");
    if (f == NULL)
    {
        return errno;
    }
#endif
    CGXXmlReader reader(f);
    while (!reader.IsEOF())
    {
        if (reader.IsStartElement())
        {
            target = reader.GetName();
            if (target == "Objects")
            {
                // IsStartElement already consumed the opening tag.
            }
            else if (target.find("GXDLMS", 0, 5) == 0)
            {
                type = CGXDLMSConverter::ValueOfObjectType(target.c_str());
                if (type == DLMS_OBJECT_TYPE_NONE)
                {
                    //Invalid object type.
                    ret = DLMS_ERROR_CODE_INVALID_PARAMETER;
                    break;
                }
                obj = CGXDLMSObjectFactory::CreateObject(type);
                if (obj == NULL) { ret = DLMS_ERROR_CODE_INVALID_PARAMETER; break; }
                obj->SetVersion(0);
                this->push_back(obj);
                m_XmlFields[obj].name = target;
            }
            else if (target == "SN")
            {
                if (obj != NULL)
                {
                    obj->SetShortName(reader.ReadElementContentAsInt("SN"));
                }
            }
            else if (target == "LN")
            {
                if (obj != NULL)
                {
                    if ((ret = CGXDLMSObject::SetLogicalName(obj, reader.ReadElementContentAsString("LN"))) != 0)
                    {
                        break;
                    }
                }
            }
            else if (target == "Description")
            {
                if (obj != NULL)
                {
                    obj->SetDescription(reader.ReadElementContentAsString("Description"));
                }
            }
            else if (target == "Version")
            {
                if (obj != NULL)
                {
                    obj->SetVersion(reader.ReadElementContentAsInt("Version"));
                }
            }
#ifndef DLMS_IGNORE_REGISTER
            else if (obj && obj->GetObjectType() == DLMS_OBJECT_TYPE_REGISTER && target == "Unit")
                static_cast<CGXDLMSRegister*>(obj)->SetUnit((unsigned char)reader.ReadElementContentAsInt("Unit"));
            else if (obj && obj->GetObjectType() == DLMS_OBJECT_TYPE_REGISTER && target == "Scaler")
            {
                std::istringstream input(reader.ReadElementContentAsString("Scaler"));
                input.imbue(std::locale::classic());
                double scaler;
                if (!(input >> scaler) || scaler <= 0) { ret = DLMS_ERROR_CODE_INVALID_PARAMETER; break; }
                static_cast<CGXDLMSRegister*>(obj)->SetScaler(scaler);
            }
#endif
#ifndef DLMS_IGNORE_CLOCK
            else if (obj && obj->GetObjectType() == DLMS_OBJECT_TYPE_CLOCK && target == "Time")
            {
                std::string text = reader.ReadElementContentAsString("Time");
                if (!text.empty())
                {
                    int month, day, year, hour, minute, second;
                    char slash1, slash2, space, colon1, colon2;
                    std::istringstream input(text);
                    input.imbue(std::locale::classic());
                    if (!(input >> month >> slash1 >> day >> slash2 >> year) ||
                        !input.get(space) || !(input >> hour >> colon1 >> minute >> colon2 >> second) ||
                        slash1 != '/' || slash2 != '/' || space != ' ' || colon1 != ':' || colon2 != ':' ||
                        month < 1 || month > 12 || day < 1 || day > 31 || year < 0 || year > 9999 ||
                        hour < 0 || hour > 23 || minute < 0 || minute > 59 || second < 0 || second > 60)
                    {
                        ret = DLMS_ERROR_CODE_INVALID_PARAMETER;
                        break;
                    }
                    CGXDateTime time(year, month, day, hour, minute, second, 0);
                    std::string offset;
                    if (input >> offset)
                    {
                        if (offset.size() != 6 || (offset[0] != '+' && offset[0] != '-') || offset[3] != ':' ||
                            offset.substr(1, 2).find_first_not_of("0123456789") != std::string::npos ||
                            offset.substr(4).find_first_not_of("0123456789") != std::string::npos)
                        {
                            ret = DLMS_ERROR_CODE_INVALID_PARAMETER;
                            break;
                        }
                        int hours = std::atoi(offset.c_str() + 1);
                        int minutes = std::atoi(offset.c_str() + 4);
                        if (minutes > 59 || hours > 14 || (hours == 14 && minutes != 0))
                        {
                            ret = DLMS_ERROR_CODE_INVALID_PARAMETER;
                            break;
                        }
                        time.SetDeviation((offset[0] == '-' ? 1 : -1) * (hours * 60 + minutes));
                    }
                    static_cast<CGXDLMSClock*>(obj)->SetTime(time);
                    std::ostringstream field;
                    field.imbue(std::locale::classic());
                    field << "    <Time>" << std::setfill('0') << std::setw(2) << month
                        << '/' << std::setw(2) << day << '/' << std::setw(4) << year
                        << ' ' << std::setw(2) << hour << ':' << std::setw(2) << minute
                        << ':' << std::setw(2) << second << offset << "</Time>\n";
                    m_XmlFields[obj].extra += field.str();
                }
            }
            else if (obj && obj->GetObjectType() == DLMS_OBJECT_TYPE_CLOCK && target == "TimeZone")
            {
                short zone = (short)reader.ReadElementContentAsInt("TimeZone");
                static_cast<CGXDLMSClock*>(obj)->SetTimeZone(zone);
                m_XmlFields[obj].extra += "    <TimeZone>" + GXHelpers::IntToString(zone) + "</TimeZone>\n";
            }
#endif
            else if (obj && (obj->GetObjectType() == DLMS_OBJECT_TYPE_REGISTER || obj->GetObjectType() == DLMS_OBJECT_TYPE_DATA)
                && target.compare(0, 6, "Value ") == 0)
            {
                size_t pos = target.find(" Type=\"");
                if (pos == std::string::npos) { ret = DLMS_ERROR_CODE_INVALID_PARAMETER; break; }
                int kind = std::atoi(target.c_str() + pos + 7);
                if (kind == 0) continue;
                CGXDLMSVariant value;
                value = reader.ReadElementContentAsString(target.c_str());
                ret = value.ChangeType((DLMS_DATA_TYPE)kind);
                if (ret != 0) break;
                obj->SetDataType(2, (DLMS_DATA_TYPE)kind);
#ifndef DLMS_IGNORE_DATA
                if (obj->GetObjectType() == DLMS_OBJECT_TYPE_DATA)
                    static_cast<CGXDLMSData*>(obj)->SetValue(value);
#endif
#ifndef DLMS_IGNORE_REGISTER
                if (obj->GetObjectType() == DLMS_OBJECT_TYPE_REGISTER)
                    static_cast<CGXDLMSRegister*>(obj)->SetValue(value);
#endif
            }
            else if (target.compare(0, 7, "/GXDLMS") == 0)
            {
                if (obj && !m_XmlFields[obj].extra.empty())
                    obj->GetValues(m_XmlFields[obj].initial);
                obj = NULL;
            }
            else if (obj && !target.empty() && target[0] != '/')
            {
                // LN and Version inside a capture list belong to its columns.
                std::string field;
                if (!reader.ReadField(field)) { ret = DLMS_ERROR_CODE_INVALID_PARAMETER; break; }
                const std::string tag = target.substr(0, target.find_first_of(" /\t"));
                if (tag == "Access" || tag == "Access3" || tag == "MethodAccess" || tag == "MethodAccess3")
                    m_XmlFields[obj].access += "    " + field + "\n";
                else
                    m_XmlFields[obj].extra += "    " + field + "\n";
            }
        }
        else
        {
            reader.Read();
        }
    }
    if (f != NULL)
    {
        fclose(f);
    }
    return ret;
}
