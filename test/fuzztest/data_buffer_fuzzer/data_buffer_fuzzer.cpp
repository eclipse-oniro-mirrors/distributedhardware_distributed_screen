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

#include "data_buffer_fuzzer.h"

#include <cstddef>
#include <cstdint>

#include "data_buffer.h"
#include "dscreen_constants.h"
#include "fuzzer/FuzzedDataProvider.h"

namespace OHOS {
namespace DistributedHardware {
void DataBufferFuzzTest(const uint8_t *data, size_t size)
{
    if ((data == nullptr) || (size == 0)) {
        return;
    }

    FuzzedDataProvider dataProvider(data, size);
    size_t capacity = dataProvider.ConsumeIntegral<size_t>() % (DATA_BUFFER_MAX_SIZE + 1);

    DataBuffer buffer(capacity);
    buffer.Capacity();
    buffer.Data();

    size_t newSize = dataProvider.ConsumeIntegral<size_t>() % (DATA_BUFFER_MAX_SIZE + 1);
    buffer.SetSize(newSize);
    buffer.Capacity();

    uint8_t dataType = dataProvider.ConsumeIntegral<uint8_t>();
    buffer.SetDataType(dataType);
    buffer.DataType();

    size_t dataNumber = dataProvider.ConsumeIntegral<size_t>();
    buffer.SetDataNumber(dataNumber);
    buffer.DataNumber();

    size_t resetCap = dataProvider.ConsumeIntegral<size_t>() % (DATA_BUFFER_MAX_SIZE + 1);
    buffer.ResetCapcity(resetCap);

    DirtyRect rect;
    rect.xPos = dataProvider.ConsumeIntegral<uint32_t>();
    rect.yPos = dataProvider.ConsumeIntegral<uint32_t>();
    rect.width = dataProvider.ConsumeIntegral<uint32_t>();
    rect.height = dataProvider.ConsumeIntegral<uint32_t>();
    rect.dirtySize = dataProvider.ConsumeIntegral<uint32_t>();
    buffer.AddDirtyRect(rect);
    buffer.GetDirtyRectVec();

    // Use heap allocation to avoid stack overflow (DATA_BUFFER_MAX_SIZE = 10MB)
    size_t dataOffset = dataProvider.ConsumeIntegral<size_t>() % (DATA_BUFFER_MAX_SIZE + 1);
    size_t dataSize = dataProvider.ConsumeIntegral<size_t>() % (DATA_BUFFER_MAX_SIZE + 1);
    uint8_t *output = new (std::nothrow) uint8_t[DATA_BUFFER_MAX_SIZE];
    if (output != nullptr) {
        buffer.GetData(static_cast<int32_t>(dataOffset), static_cast<int32_t>(dataSize), output);
        delete[] output;
    }
}
} // namespace DistributedHardware
} // namespace OHOS

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    OHOS::DistributedHardware::DataBufferFuzzTest(data, size);
    return 0;
}
