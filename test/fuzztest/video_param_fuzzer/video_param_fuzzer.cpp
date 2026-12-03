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

#include "video_param_fuzzer.h"

#include <cstddef>
#include <cstdint>

#include "fuzzer/FuzzedDataProvider.h"
#include "nlohmann/json.hpp"
#include "video_param.h"

namespace OHOS {
namespace DistributedHardware {
void VideoParamFuzzTest(const uint8_t *data, size_t size)
{
    if ((data == nullptr) || (size == 0)) {
        return;
    }

    FuzzedDataProvider dataProvider(data, size);
    uint32_t screenWidth = dataProvider.ConsumeIntegral<uint32_t>();
    uint32_t screenHeight = dataProvider.ConsumeIntegral<uint32_t>();
    uint32_t videoWidth = dataProvider.ConsumeIntegral<uint32_t>();
    uint32_t videoHeight = dataProvider.ConsumeIntegral<uint32_t>();
    double fps = dataProvider.ConsumeFloatingPoint<double>();
    uint8_t codecType = dataProvider.ConsumeIntegral<uint8_t>();
    uint8_t videoFormat = dataProvider.ConsumeIntegral<uint8_t>();
    bool isPartialRefresh = dataProvider.ConsumeBool();

    VideoParam videoParam;
    videoParam.SetScreenWidth(screenWidth);
    videoParam.GetScreenWidth();
    videoParam.SetScreenHeight(screenHeight);
    videoParam.GetScreenHeight();
    videoParam.SetVideoWidth(videoWidth);
    videoParam.GetVideoWidth();
    videoParam.SetVideoHeight(videoHeight);
    videoParam.GetVideoHeight();
    videoParam.SetFps(fps);
    videoParam.GetFps();
    videoParam.SetCodecType(codecType);
    videoParam.GetCodecType();
    videoParam.SetVideoFormat(videoFormat);
    videoParam.GetVideoFormat();
    videoParam.SetPartialRefreshFlag(isPartialRefresh);
    videoParam.GetPartialRefreshFlag();

    nlohmann::json jsonData = videoParam;
    VideoParam restoredParam = jsonData.get<VideoParam>();
    (void)restoredParam;

    size_t remainingSize = dataProvider.remaining_bytes();
    if (remainingSize > 0) {
        std::string jsonStr(dataProvider.ConsumeRandomLengthString());
        nlohmann::json fuzzJson = nlohmann::json::parse(jsonStr, nullptr, false);
        if (!fuzzJson.is_discarded()) {
            VideoParam fuzzParam = fuzzJson.get<VideoParam>();
            (void)fuzzParam;
        }
    }
}
} // namespace DistributedHardware
} // namespace OHOS

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    OHOS::DistributedHardware::VideoParamFuzzTest(data, size);
    return 0;
}
