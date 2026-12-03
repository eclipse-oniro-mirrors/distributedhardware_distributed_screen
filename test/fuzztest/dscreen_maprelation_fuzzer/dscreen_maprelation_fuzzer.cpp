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

#include "dscreen_maprelation_fuzzer.h"

#include <cstddef>
#include <cstdint>

#include "dscreen_maprelation.h"
#include "fuzzer/FuzzedDataProvider.h"
#include "nlohmann/json.hpp"

namespace OHOS {
namespace DistributedHardware {
void DScreenMapRelationFuzzTest(const uint8_t *data, size_t size)
{
    if ((data == nullptr) || (size == 0)) {
        return;
    }

    FuzzedDataProvider dataProvider(data, size);
    uint64_t displayId = dataProvider.ConsumeIntegral<uint64_t>();
    uint64_t screenId = dataProvider.ConsumeIntegral<uint64_t>();

    DScreenMapRelation relation;
    relation.SetDisplayId(displayId);
    relation.GetDisplayId();
    relation.SetScreenId(screenId);
    relation.GetScreenId();

    DisplayRect displayRect;
    displayRect.startX = dataProvider.ConsumeIntegral<int32_t>();
    displayRect.startY = dataProvider.ConsumeIntegral<int32_t>();
    displayRect.width = dataProvider.ConsumeIntegral<int32_t>();
    displayRect.height = dataProvider.ConsumeIntegral<int32_t>();
    relation.SetDisplayRect(displayRect);
    relation.GetDisplayRect();

    ScreenRect screenRect;
    screenRect.startX = dataProvider.ConsumeIntegral<int32_t>();
    screenRect.startY = dataProvider.ConsumeIntegral<int32_t>();
    screenRect.width = dataProvider.ConsumeIntegral<uint32_t>();
    screenRect.height = dataProvider.ConsumeIntegral<uint32_t>();
    relation.SetScreenRect(screenRect);
    relation.GetScreenRect();

    nlohmann::json jsonData = relation;
    DScreenMapRelation restoredRelation = jsonData.get<DScreenMapRelation>();
    (void)restoredRelation;

    size_t remainingSize = dataProvider.remaining_bytes();
    if (remainingSize > 0) {
        std::string jsonStr(dataProvider.ConsumeRandomLengthString());
        nlohmann::json fuzzJson = nlohmann::json::parse(jsonStr, nullptr, false);
        if (!fuzzJson.is_discarded()) {
            DScreenMapRelation fuzzRelation = fuzzJson.get<DScreenMapRelation>();
            (void)fuzzRelation;
        }
    }
}
} // namespace DistributedHardware
} // namespace OHOS

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    OHOS::DistributedHardware::DScreenMapRelationFuzzTest(data, size);
    return 0;
}
