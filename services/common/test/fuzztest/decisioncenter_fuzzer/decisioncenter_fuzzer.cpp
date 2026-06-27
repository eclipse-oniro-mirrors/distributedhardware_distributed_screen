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

#include "decisioncenter_fuzzer.h"

#include <memory>
#include <vector>

#include "fuzzer/FuzzedDataProvider.h"
#include "screen_decision_center.h"

namespace OHOS {
namespace DistributedHardware {
namespace {
constexpr uint32_t MAX_RECT_COUNT = 8;
constexpr uint32_t MAX_SCREEN_SIZE = 4096;

OHOS::Rect ConsumeRect(FuzzedDataProvider &dataProvider)
{
    OHOS::Rect rect = {
        dataProvider.ConsumeIntegral<int32_t>(),
        dataProvider.ConsumeIntegral<int32_t>(),
        dataProvider.ConsumeIntegral<int32_t>(),
        dataProvider.ConsumeIntegral<int32_t>()
    };
    return rect;
}
}

void ScreenDecisionCenterFuzzTest(const uint8_t *data, size_t size)
{
    if ((data == nullptr) || (size == 0)) {
        return;
    }

    FuzzedDataProvider dataProvider(data, size);
    VideoParam configParam;
    configParam.SetScreenWidth(dataProvider.ConsumeIntegralInRange<uint32_t>(0, MAX_SCREEN_SIZE));
    configParam.SetScreenHeight(dataProvider.ConsumeIntegralInRange<uint32_t>(0, MAX_SCREEN_SIZE));
    configParam.SetVideoWidth(dataProvider.ConsumeIntegralInRange<uint32_t>(0, MAX_SCREEN_SIZE));
    configParam.SetVideoHeight(dataProvider.ConsumeIntegralInRange<uint32_t>(0, MAX_SCREEN_SIZE));
    ScreenDecisionCenter decisionCenter(configParam);

    std::vector<OHOS::Rect> damages;
    uint32_t rectCount = dataProvider.ConsumeIntegralInRange<uint32_t>(0, MAX_RECT_COUNT);
    for (uint32_t i = 0; i < rectCount; i++) {
        damages.push_back(ConsumeRect(dataProvider));
    }
    (void)decisionCenter.IsDirtyRectValid(damages);
    (void)decisionCenter.JudgeDirtyThreshold(damages);
    (void)decisionCenter.LimitTime(dataProvider.ConsumeIntegral<uint32_t>());

    sptr<SurfaceBuffer> surfaceBuffer = nullptr;
    (void)decisionCenter.InputBufferImage(surfaceBuffer, damages);
    std::shared_ptr<IImageSourceProcessorListener> listener = nullptr;
    std::shared_ptr<IImageSourceProcessor> imageProcessor = nullptr;
    (void)decisionCenter.ConfigureDecisionCenter(listener, imageProcessor);
    sptr<Surface> surface = nullptr;
    (void)decisionCenter.SetJpegSurface(surface);
}
} // namespace DistributedHardware
} // namespace OHOS

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    OHOS::DistributedHardware::ScreenDecisionCenterFuzzTest(data, size);
    return 0;
}
