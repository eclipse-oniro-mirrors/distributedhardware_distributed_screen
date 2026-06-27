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

#include "sourceloadcallback_fuzzer.h"

#include <string>

#include "dscreen_constants.h"
#include "dscreen_source_load_callback.h"
#include "fuzzer/FuzzedDataProvider.h"
#include "iremote_object.h"

namespace OHOS {
namespace DistributedHardware {
namespace {
constexpr size_t MAX_PARAM_SIZE = 256;
}

void SourceLoadCallbackFuzzTest(const uint8_t *data, size_t size)
{
    if ((data == nullptr) || (size == 0)) {
        return;
    }

    FuzzedDataProvider dataProvider(data, size);
    std::string params = dataProvider.ConsumeRandomLengthString(MAX_PARAM_SIZE);
    DScreenSourceLoadCallback callback(params);
    int32_t systemAbilityId = dataProvider.ConsumeIntegral<int32_t>();
    sptr<IRemoteObject> remoteObject = nullptr;
    callback.OnLoadSystemAbilitySuccess(systemAbilityId, remoteObject);
    callback.OnLoadSystemAbilitySuccess(DISTRIBUTED_HARDWARE_SCREEN_SOURCE_SA_ID, remoteObject);
    callback.OnLoadSystemAbilityFail(systemAbilityId);
}
} // namespace DistributedHardware
} // namespace OHOS

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    OHOS::DistributedHardware::SourceLoadCallbackFuzzTest(data, size);
    return 0;
}
