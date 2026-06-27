/*
 * Copyright (c) 2026 The OpenHarmony Project Authors
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "decodercallback_fuzzer.h"

#include <memory>

#include "avcodec_common.h"
#include "fuzzer/FuzzedDataProvider.h"
#include "image_decoder_callback.h"
#include "meta/format.h"

namespace OHOS {
namespace DistributedHardware {
void ImageDecoderCallbackFuzzTest(const uint8_t *data, size_t size)
{
    if ((data == nullptr) || (size == 0)) {
        return;
    }

    FuzzedDataProvider dataProvider(data, size);
    std::shared_ptr<ImageSinkDecoder> decoder = nullptr;
    ImageDecoderCallback callback(decoder);
    MediaAVCodec::AVCodecErrorType errorType = MediaAVCodec::AVCODEC_ERROR_INTERNAL;
    int32_t errorCode = dataProvider.ConsumeIntegral<int32_t>();
    uint32_t index = dataProvider.ConsumeIntegral<uint32_t>();
    MediaAVCodec::AVCodecBufferInfo info = {};
    MediaAVCodec::AVCodecBufferFlag flag = MediaAVCodec::AVCODEC_BUFFER_FLAG_NONE;
    std::shared_ptr<Media::AVSharedMemory> buffer = nullptr;
    Media::Format format;
    callback.OnError(errorType, errorCode);
    callback.OnOutputBufferAvailable(index, info, flag, buffer);
    callback.OnInputBufferAvailable(index, buffer);
    callback.OnOutputFormatChanged(format);
}
} // namespace DistributedHardware
} // namespace OHOS

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    OHOS::DistributedHardware::ImageDecoderCallbackFuzzTest(data, size);
    return 0;
}
