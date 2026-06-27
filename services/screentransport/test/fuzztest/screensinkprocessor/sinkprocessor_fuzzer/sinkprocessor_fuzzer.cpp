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

#include "sinkprocessor_fuzzer.h"

#include <memory>

#include "data_buffer.h"
#include "fuzzer/FuzzedDataProvider.h"
#include "image_sink_processor.h"

namespace OHOS {
namespace DistributedHardware {
void ImageSinkProcessorFuzzTest(const uint8_t *data, size_t size)
{
    if ((data == nullptr) || (size == 0)) {
        return;
    }

    FuzzedDataProvider dataProvider(data, size);
    ImageSinkProcessor processor;
    (void)processor.ReleaseImageProcessor();
    (void)processor.StartImageProcessor();
    (void)processor.StopImageProcessor();
    sptr<Surface> surface = nullptr;
    (void)processor.SetImageSurface(surface);
    (void)processor.ProcessImage(nullptr);
    std::shared_ptr<DataBuffer> dataBuffer = std::make_shared<DataBuffer>(0);
    dataBuffer->SetDataType(dataProvider.ConsumeIntegral<uint8_t>());
    (void)processor.ProcessImage(dataBuffer);
}
} // namespace DistributedHardware
} // namespace OHOS

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    OHOS::DistributedHardware::ImageSinkProcessorFuzzTest(data, size);
    return 0;
}
