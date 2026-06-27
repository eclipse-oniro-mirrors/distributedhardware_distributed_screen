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

#ifndef SCREEN_DECISION_CENTER_FUZZER_H
#define SCREEN_DECISION_CENTER_FUZZER_H

#define FUZZ_PROJECT_NAME "screen_decision_center_fuzzer"

#include "data_buffer.h"
#include "dscreen_errcode.h"
#include "iimage_source_processor.h"
#include "iimage_source_processor_listener.h"

namespace OHOS {
namespace DistributedHardware {
class MockDecisionCenterListener : public IImageSourceProcessorListener {
public:
    MockDecisionCenterListener() = default;
    ~MockDecisionCenterListener() = default;

    void OnImageProcessDone(const std::shared_ptr<DataBuffer> &data) override {}
    void OnProcessorStateNotify(int32_t state) override {}
    void OnDamageProcessDone(sptr<SurfaceBuffer> &surfaceBuffer,
        const std::vector<OHOS::Rect> &damages) override {}
};

class MockDecisionCenterProcessor : public IImageSourceProcessor {
public:
    MockDecisionCenterProcessor() = default;
    ~MockDecisionCenterProcessor() = default;

    int32_t ConfigureImageProcessor(const VideoParam &localParam, const VideoParam &remoteParam,
        const std::shared_ptr<IImageSourceProcessorListener> &listener) override
    {
        return DH_SUCCESS;
    }
    int32_t ReleaseImageProcessor() override { return DH_SUCCESS; }
    int32_t StartImageProcessor() override { return DH_SUCCESS; }
    int32_t StopImageProcessor() override { return DH_SUCCESS; }
    sptr<Surface> GetImageSurface() override { return nullptr; }
    sptr<Surface> GetConsumerSurface() override { return nullptr; }
    int32_t ProcessFullImage(sptr<SurfaceBuffer> &surfaceBuffer) override { return DH_SUCCESS; }
};
} // namespace DistributedHardware
} // namespace OHOS
#endif
