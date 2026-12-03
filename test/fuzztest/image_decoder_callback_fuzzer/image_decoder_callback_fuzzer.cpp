/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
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

#include "image_decoder_callback_fuzzer.h"

#include <cstddef>
#include <cstdint>

#include "avcodec_common.h"
#include "dscreen_constants.h"
#include "fuzzer/FuzzedDataProvider.h"
#include "image_decoder_callback.h"
#include "image_sink_decoder.h"
#include "iimage_sink_processor_listener.h"
#include "meta/format.h"
#include "screen_sink_trans.h"

namespace OHOS {
namespace DistributedHardware {
void ImageDecoderCallbackFuzzTest(const uint8_t *data, size_t size)
{
    if ((data == nullptr) || (size == 0)) {
        return;
    }

    FuzzedDataProvider dataProvider(data, size);
    int32_t errorCode = dataProvider.ConsumeIntegral<uint32_t>();
    uint32_t index = dataProvider.ConsumeIntegral<uint32_t>();

    std::shared_ptr<IImageSinkProcessorListener> listener = std::make_shared<ScreenSinkTrans>();
    std::shared_ptr<ImageSinkDecoder> decoder = std::make_shared<ImageSinkDecoder>(listener);
    std::shared_ptr<ImageDecoderCallback> decoderCallback = std::make_shared<ImageDecoderCallback>(decoder);

    MediaAVCodec::AVCodecErrorType errorType = MediaAVCodec::AVCODEC_ERROR_INTERNAL;
    decoderCallback->OnError(errorType, errorCode);

    std::shared_ptr<Media::AVSharedMemory> buffer = nullptr;
    decoderCallback->OnInputBufferAvailable(index, buffer);

    MediaAVCodec::AVCodecBufferInfo info;
    MediaAVCodec::AVCodecBufferFlag flag = MediaAVCodec::AVCODEC_BUFFER_FLAG_NONE;
    decoderCallback->OnOutputBufferAvailable(index, info, flag, buffer);

    Media::Format format;
    int32_t width = dataProvider.ConsumeIntegral<int32_t>();
    int32_t height = dataProvider.ConsumeIntegral<int32_t>();
    format.PutIntValue(KEY_WIDTH, width);
    format.PutIntValue(KEY_HEIGHT, height);
    decoderCallback->OnOutputFormatChanged(format);
}
} // namespace DistributedHardware
} // namespace OHOS

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    OHOS::DistributedHardware::ImageDecoderCallbackFuzzTest(data, size);
    return 0;
}
