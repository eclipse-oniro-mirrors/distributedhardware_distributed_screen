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

#include "screen_decision_center_fuzzer.h"

#include <cstddef>
#include <cstdint>

#include "dscreen_constants.h"
#include "fuzzer/FuzzedDataProvider.h"
#include "screen_decision_center.h"
#include "video_param.h"

namespace OHOS {
namespace DistributedHardware {
void ScreenDecisionCenterFuzzTest(const uint8_t *data, size_t size)
{
    if ((data == nullptr) || (size == 0)) {
        return;
    }

    FuzzedDataProvider dataProvider(data, size);

    VideoParam configParam;
    configParam.SetScreenWidth(dataProvider.ConsumeIntegral<uint32_t>());
    configParam.SetScreenHeight(dataProvider.ConsumeIntegral<uint32_t>());
    configParam.SetVideoWidth(dataProvider.ConsumeIntegral<uint32_t>());
    configParam.SetVideoHeight(dataProvider.ConsumeIntegral<uint32_t>());

    ScreenDecisionCenter decisionCenter(configParam);

    std::vector<OHOS::Rect> damages;
    int32_t numRects = dataProvider.ConsumeIntegral<int32_t>() % DIRTY_MAX_SIZE;
    for (int32_t i = 0; i < numRects; i++) {
        OHOS::Rect rect;
        rect.x = dataProvider.ConsumeIntegral<int32_t>();
        rect.y = dataProvider.ConsumeIntegral<int32_t>();
        rect.w = dataProvider.ConsumeIntegral<int32_t>();
        rect.h = dataProvider.ConsumeIntegral<int32_t>();
        damages.push_back(rect);
    }
    decisionCenter.IsDirtyRectValid(damages);
    decisionCenter.JudgeDirtyThreshold(damages);

    uint32_t timeThreshold = dataProvider.ConsumeIntegral<uint32_t>();
    decisionCenter.LimitTime(timeThreshold);

    sptr<SurfaceBuffer> surfaceBuffer = nullptr;
    decisionCenter.InputBufferImage(surfaceBuffer, damages);

    std::shared_ptr<IImageSourceProcessorListener> listener =
        std::make_shared<MockDecisionCenterListener>();
    std::shared_ptr<IImageSourceProcessor> processor =
        std::make_shared<MockDecisionCenterProcessor>();
    decisionCenter.ConfigureDecisionCenter(listener, processor);

    sptr<Surface> surface = nullptr;
    decisionCenter.SetJpegSurface(surface);
}
} // namespace DistributedHardware
} // namespace OHOS

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    OHOS::DistributedHardware::ScreenDecisionCenterFuzzTest(data, size);
    return 0;
}
