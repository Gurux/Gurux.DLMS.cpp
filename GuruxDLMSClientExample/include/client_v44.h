#pragma once
#include "GXV44Encoder.h"
#include "GXV44Decoder.h"
class ClientV44 : public IGXCompression
{
    int Compress(CGXCompressionOptions&, CGXByteBuffer& data, bool& compressed) override
    {
        CGXByteBuffer packed;
        int status = CGXV44Encoder().Compress(data, packed);
        data.SetPosition(0);
        if (status) return DLMS_ERROR_CODE_INVALID_PARAMETER;
        compressed = packed.GetSize() && packed.GetSize() < data.GetSize();
        if (!compressed) return 0;
        data.Clear();
        return data.Set(&packed);
    }
    int Decompress(CGXCompressionOptions&, CGXByteBuffer& data, unsigned long limit) override
    {
        CGXV44Decoder decoder;
        CGXByteBuffer decoded;
        if (decoder.Decompress(data, decoded) || !decoded.GetSize() || decoded.GetSize() > limit)
            return DLMS_ERROR_CODE_INVALID_DECIPHERING_ERROR;
        data.Clear();
        return data.Set(&decoded);
    }
};
