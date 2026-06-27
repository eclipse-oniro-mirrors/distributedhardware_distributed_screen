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

#include "dscreen_json_util_fuzzer.h"

#include <cstddef>
#include <cstdint>
#include <string>

#include "dscreen_json_util.h"
#include "fuzzer/FuzzedDataProvider.h"
#include "nlohmann/json.hpp"

namespace OHOS {
namespace DistributedHardware {
void DscreenJsonUtilFuzzTest(const uint8_t *data, size_t size)
{
    if ((data == nullptr) || (size == 0)) {
        return;
    }

    FuzzedDataProvider dataProvider(data, size);

    // Build a JSON object with known typed values
    nlohmann::json obj;
    std::string strKey = "strVal";
    std::string intKey = "intVal";
    std::string uintKey = "uintVal";
    std::string floatKey = "floatVal";
    std::string arrKey = "arrVal";
    std::string boolKey = "boolVal";
    std::string missingKey = "nonexistent";

    obj[strKey] = dataProvider.ConsumeRandomLengthString();
    obj[intKey] = dataProvider.ConsumeIntegral<int32_t>();
    obj[uintKey] = dataProvider.ConsumeIntegral<uint32_t>();
    obj[floatKey] = dataProvider.ConsumeFloatingPoint<double>();
    obj[arrKey] = nlohmann::json::array({1, 2, 3});
    obj[boolKey] = dataProvider.ConsumeBool();

    // Each IsXxx: correct key (true), wrong-type key (false), missing key (false)
    IsString(obj, strKey);
    IsString(obj, intKey);
    IsString(obj, missingKey);

    IsInt32(obj, intKey);
    IsInt32(obj, strKey);
    IsInt32(obj, missingKey);

    IsUInt32(obj, uintKey);
    IsUInt32(obj, intKey);
    IsUInt32(obj, missingKey);

    IsUInt8(obj, uintKey);
    IsUInt8(obj, intKey);
    IsUInt8(obj, missingKey);

    IsInt64(obj, intKey);
    IsInt64(obj, strKey);
    IsInt64(obj, missingKey);

    IsUInt64(obj, uintKey);
    IsUInt64(obj, intKey);
    IsUInt64(obj, missingKey);

    IsFloat(obj, floatKey);
    IsFloat(obj, intKey);
    IsFloat(obj, missingKey);

    IsArray(obj, arrKey);
    IsArray(obj, strKey);
    IsArray(obj, missingKey);

    IsBool(obj, boolKey);
    IsBool(obj, strKey);
    IsBool(obj, missingKey);

    // Fuzzed JSON — hit arbitrary paths
    size_t remaining = dataProvider.remaining_bytes();
    if (remaining > 0) {
        std::string rawJson(dataProvider.ConsumeRandomLengthString());
        nlohmann::json fuzzObj = nlohmann::json::parse(rawJson, nullptr, false);
        if (!fuzzObj.is_discarded() && fuzzObj.is_object()) {
            for (auto it = fuzzObj.begin(); it != fuzzObj.end(); ++it) {
                IsString(fuzzObj, it.key());
                IsInt32(fuzzObj, it.key());
                IsUInt32(fuzzObj, it.key());
                IsUInt8(fuzzObj, it.key());
                IsInt64(fuzzObj, it.key());
                IsUInt64(fuzzObj, it.key());
                IsFloat(fuzzObj, it.key());
                IsArray(fuzzObj, it.key());
                IsBool(fuzzObj, it.key());
            }
        }
    }
}
} // namespace DistributedHardware
} // namespace OHOS

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    OHOS::DistributedHardware::DscreenJsonUtilFuzzTest(data, size);
    return 0;
}
