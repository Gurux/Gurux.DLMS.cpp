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

#include "../include/GXCertificateTrust.h"
#include "../include/GXx509Certificate.h"
#include "../include/GXEcdsa.h"
#include <ctime>
#include <list>
#include <utility>
#include <string>
#include <set>
#include <stdexcept>

namespace
{
typedef CGXCertificateTrust::Der Bytes;

Bytes triplet(unsigned char first, unsigned char second, unsigned char third)
{
    const unsigned char values[] = {first, second, third};
    return Bytes(values, values + 3);
}

void require(bool ok)
{
    if (!ok)
    {
        throw std::invalid_argument("Invalid DLMS certificate");
    }
}

// Retain exact encoded issuer and subject names and path constraints.
struct Reader
{
    const unsigned char* p;
    size_t size;
    Reader(const unsigned char* data, size_t count) : p(data), size(count) {}
    Bytes bytes() const
    {
        return Bytes(p, p + size);
    }

    Reader take(unsigned char tag)
    {
        require(size >= 2 && p[0] == tag);
        size_t length = p[1];
        p += 2;
        size -= 2;
        if (length >= 128)
        {
            size_t n = length & 127;
            require(n && n <= 2 && n <= size && *p);
            length = *p++;
            if (n == 2)
            {
                length = length * 256 + *p++;
            }
            size -= n;
            require(length >= 128);
        }
        require(length <= size);
        Reader result(p, length);
        p += length;
        size -= length;
        return result;
    }

    std::string date()
    {
        require(size && (*p == 23 || *p == 24));
        bool utc = *p == 23;
        Reader value = take(*p);
        require(value.size == (utc ? 13u : 15u) && value.p[value.size - 1] == 'Z');
        std::string s(value.p, value.p + value.size - 1);
        require(s.find_first_not_of("0123456789") == std::string::npos);
        return utc ? (s[0] < '5' ? "20" : "19") + s : s;
    }
};

struct Certificate
{
    CGXx509Certificate gx;
    Bytes issuer, subject;
    size_t limit;
    bool current;
    bool anchor;
    bool visited;

    Certificate(const Bytes& der, bool root) : limit(65535), anchor(root), visited(false)
    {
        require(!der.empty() && der.size() <= 8192);
        Reader input(&der[0], der.size());
        Reader cert = input.take(48);
        Reader tbs = cert.take(48);
        require(!input.size && tbs.take(160).bytes() == triplet(2, 1, 2));
        tbs.take(2);
        require(tbs.take(48).bytes() == cert.take(48).bytes());
        cert.take(3);
        require(!cert.size);
        issuer = tbs.take(48).bytes();
        Reader dates = tbs.take(48);
        std::string start = dates.date();
        std::string end = dates.date();
        std::time_t now = std::time(NULL);
        std::tm utc;
#ifdef _WIN32
        require(gmtime_s(&utc, &now) == 0);
#else
        require(gmtime_r(&now, &utc) != NULL);
#endif
        char stamp[16];
        require(!dates.size && std::strftime(stamp, sizeof(stamp), "%Y%m%d%H%M%S", &utc) == 14);
        current = start <= stamp && end >= stamp;
        subject = tbs.take(48).bytes();
        tbs.take(48);
        Reader wrapper = tbs.take(163);
        Reader extensions = wrapper.take(48);
        require(!wrapper.size && !tbs.size);
        std::set<Bytes> seen;
        while (extensions.size)
        {
            Reader ext = extensions.take(48);
            Bytes oid = ext.take(6).bytes();
            require(seen.insert(oid).second && oid != triplet(85, 29, 30));
            bool basic = oid == triplet(85, 29, 19);
            if (ext.size && *ext.p == 1)
            {
                require(ext.take(1).bytes() == Bytes(1, 255));
                require(basic || oid == triplet(85, 29, 15));
            }
            Reader value = ext.take(4);
            require(!ext.size);
            if (basic)
            {
                Reader flags = value.take(48);
                require(!value.size);
                if (flags.size)
                {
                    require(flags.take(1).bytes() == Bytes(1, 255));
                }
                if (flags.size)
                {
                    Reader n = flags.take(2);
                    require(!flags.size && n.size && n.size <= 2 && *n.p < 128);
                    limit = n.size == 1 ? *n.p : n.p[0] * 256 + n.p[1];
                }
            }
        }
        require(!CGXx509Certificate::FromByteArray(&der[0], (uint16_t)der.size(), gx));
        require(!CGXEcdsa::Validate(gx.GetPublicKey()));
    }

    bool ca()
    {
        return current && gx.IsBasicConstraints() && (gx.GetKeyUsage() & DLMS_KEY_USAGE_KEY_CERT_SIGN);
    }

    bool leaf(ECC scheme)
    {
        CGXByteBuffer title;
        int usage = gx.GetKeyUsage();
        return current && !gx.IsBasicConstraints() && gx.GetPublicKey().GetScheme() == scheme && usage &&
               !(usage & ~(DLMS_KEY_USAGE_DIGITAL_SIGNATURE | DLMS_KEY_USAGE_KEY_AGREEMENT)) &&
               !gx.GetSystemTitle(title) && title.GetSize() == 8;
    }

    bool issuedBy(Certificate& parent)
    {
        bool valid = false;
        return issuer == parent.subject && !gx.IsCertified(parent.gx.GetPublicKey(), valid) && valid;
    }
};
}

bool CGXCertificateTrust::Direct(const Der& leaf, ECC scheme, const Der& pin)
{
    try
    {
        return leaf == pin && Certificate(leaf, false).leaf(scheme);
    }
    catch (...)
    {
        return false;
    }
}

bool CGXCertificateTrust::Chain(const Der& leaf, ECC scheme, const Certificates& roots,
                                const Certificates& intermediates)
{
    try
    {
        Certificate target(leaf, false);
        if (!target.leaf(scheme) && !(target.ca() && target.subject != target.issuer))
        {
            return false;
        }
        // List nodes own the parsed certificates and keep queued pointers stable.
        std::list<Certificate> authorities;
        const Certificates* lists[] = {&roots, &intermediates};
        for (size_t group = 0; group < 2; ++group)
        {
            const Certificates& list = *lists[group];
            for (size_t index = 0; index < list.size(); ++index)
            {
                authorities.push_back(Certificate(list[index], group == 0));
                if (!authorities.back().ca())
                {
                    authorities.pop_back();
                }
            }
        }
        // Visit each issuer first at its shortest distance from the target.
        std::vector<std::pair<Certificate*, size_t> > pending;
        pending.push_back(std::make_pair(&target, target.ca() ? 1u : 0u));
        for (size_t i = 0; i < pending.size(); ++i)
        {
            Certificate& child = *pending[i].first;
            size_t depth = pending[i].second;
            for (std::list<Certificate>::iterator ca = authorities.begin(); ca != authorities.end(); ++ca)
            {
                if (ca->visited || ca->limit < depth || !child.issuedBy(*ca))
                {
                    continue;
                }
                ca->visited = true;
                if (ca->anchor)
                {
                    if (ca->issuedBy(*ca))
                    {
                        return true;
                    }
                }
                else if (depth < 16)
                {
                    pending.push_back(std::make_pair(&*ca, depth + 1));
                }
            }
        }
    }
    catch (...)
    {
        return false;
    }
    return false;
}
