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

#include "dscreen_source_service_fuzzer.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "dscreen_source_callback.h"
#include "dscreen_source_service.h"
#include "fuzzer/FuzzedDataProvider.h"
#include "idscreen_source.h"
#include "string_ex.h"

namespace OHOS {
namespace DistributedHardware {
void DscreenSourceServiceFuzzTest(const uint8_t *data, size_t size)
{
    if ((data == nullptr) || (size == 0)) {
        return;
    }

    FuzzedDataProvider dataProvider(data, size);
    std::string version(dataProvider.ConsumeRandomLengthString());
    std::string dhId(dataProvider.ConsumeRandomLengthString());
    std::string devId(dataProvider.ConsumeRandomLengthString());
    std::string reqId(dataProvider.ConsumeRandomLengthString());
    std::string eventContent(dataProvider.ConsumeRandomLengthString());
    std::string params(dataProvider.ConsumeRandomLengthString());
    std::string key(dataProvider.ConsumeRandomLengthString());
    std::string value(dataProvider.ConsumeRandomLengthString());
    EnableParam enableParam;
    enableParam.sinkVersion = version;
    enableParam.sinkAttrs = "";
    uint32_t eventCode = 1;

    std::shared_ptr<DScreenSourceService> sourceServicePtr =
        std::make_shared<DScreenSourceService>(0, false);
    sptr<IDScreenSourceCallback> callback(new (std::nothrow) DScreenSourceCallback());
    if (callback == nullptr) {
        return;
    }

    // Call public methods only
    sourceServicePtr->InitSource(params, callback);
    sourceServicePtr->RegisterDistributedHardware(devId, dhId, enableParam, reqId);
    sourceServicePtr->DScreenNotify(devId, eventCode, eventContent);
    sourceServicePtr->UnregisterDistributedHardware(devId, dhId, reqId);
    sourceServicePtr->ConfigDistributedHardware(devId, dhId, key, value);

    // Dump with fuzzed args
    std::vector<std::u16string> dumpArgs;
    dumpArgs.push_back(Str8ToStr16(dataProvider.ConsumeRandomLengthString()));
    int32_t fd = dataProvider.ConsumeIntegral<int32_t>();
    sourceServicePtr->Dump(fd, dumpArgs);

    sourceServicePtr->ReleaseSource();
}
} // namespace DistributedHardware
} // namespace OHOS

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    OHOS::DistributedHardware::DscreenSourceServiceFuzzTest(data, size);
    return 0;
}
