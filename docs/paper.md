***Runtime Action Shielding for Safe Reinforcement Learning-Based Network Defense***

# **Abstract**

# **Introduction**

1. ## **Background**

Sự phát triển nhanh chóng của hạ tầng mạng hiện đại đặt ra nhiều thách thức trong việc giám sát và bảo vệ hệ thống trước các cuộc tấn công mạng ngày càng tinh vi \[1\], \[2\]. Bên cạnh đó, tình trạng thiếu hụt chuyên gia an ninh mạng \[1\] cùng với hạn chế của security policy và firewall rule tĩnh, vốn được cập nhật thủ công và chậm \[3\], khiến việc phát hiện và ứng phó kịp thời với các cuộc tấn công có tốc độ cao và liên tục thay đổi trở nên khó khăn.

Để giải quyết những hạn chế này, các nghiên cứu trong lĩnh vực Autonomous Cyber Network Defence (ACND) đã ứng dụng Reinforcement Learning (RL) và Deep Reinforcement Learning (DRL) để phát triển các agent phòng thủ có khả năng quan sát trạng thái mạng, chọn action phù hợp và cải thiện policy phòng thủ dựa trên kết quả thu được trong quá trình tương tác với hệ thống \[1\], \[2\]. Các thuật toán như Deep Q-Networks (DQN) \[3\]–\[5\] và Proximal Policy Optimization (PPO) \[3\] đã được nghiên cứu trong các bài toán phòng thủ mạng, cho thấy tiềm năng ứng dụng RL trong việc tự động hóa và thích ứng với các tình huống tấn công khác nhau.

Tuy nhiên, việc triển khai RL agent trên hệ thống mạng thực tế vẫn còn nhiều thách thức về độ tin cậy khi vận hành \[1\]. Trong phòng thủ mạng, action của agent như block một địa chỉ IP hay áp dụng filter có thể ảnh hưởng đến benign traffic và hoạt động của mạng, nên một số nghiên cứu đã đưa tiêu chí bảo toàn benign traffic vào thiết kế hoặc đánh giá agent \[5\], \[6\]. Để giải quyết vấn đề này, đề tài xây dựng và đánh giá một lớp Rule-based Runtime Action Shield nhằm kiểm tra và điều chỉnh các action trước khi thực thi, kết hợp với PPO làm base agent. Giải pháp được triển khai trong môi trường lab mạng cô lập để đánh giá hiệu quả của Action Shield trong việc bảo đảm an toàn khi thực thi action và duy trì availability của hệ thống.

2. **Problem Statement**

RL agent thường được huấn luyện bằng cách tối đa hóa tổng reward, nhưng giá trị này không phải lúc nào cũng phản ánh đầy đủ mức độ đáp ứng các mục tiêu bảo vệ cụ thể. Morris et al. \[7\] đánh giá các agent của CAGE Challenge 2 trong CybORG và ghi nhận trường hợp một agent có mean total reward tốt hơn nhưng lại đạt điểm thấp hơn ở tiêu chí bảo vệ operational server so với agent còn lại. Điều này cho thấy cần kết hợp reward với các chỉ số đánh giá phản ánh trực tiếp hiệu quả bảo vệ hệ thống. Ở góc độ tổng quát hơn, Skalse et al. \[8\] phân tích hiện tượng reward hacking, trong đó việc tối ưu một proxy reward không bảo đảm kết quả tương ứng với mục tiêu thực sự cần đạt được. Vì vậy, chỉ dựa vào reward để đánh giá hành vi của agent có thể chưa đủ để xác định liệu các action được chọn có đáp ứng những yêu cầu an toàn đã đặt ra hay không \[8\].

Chẳng hạn, trong bài toán firewall, agent có thể đề xuất chặn toàn bộ subnet /24 để giảm lưu lượng tấn công. Nếu reward không phản ánh đủ tác động đến người dùng hợp lệ, action này vẫn có thể được ưu tiên dù làm gián đoạn kết nối của các host hợp lệ trong cùng subnet, tức vi phạm safety constraint khi thực thi. Vì vậy, đồ án đặt giả thuyết rằng PPO không có Shield có thể sinh ra các action vi phạm các safety constraint đã xác định, và việc đặt một lớp kiểm tra tách khỏi policy giúp giảm tỷ lệ vi phạm này. Giả thuyết được kiểm chứng qua RQ1.

**G1 – Thiếu đặc tả và thực thi các safety constraint chuyên biệt cho firewall**

Một số nghiên cứu đã đề xuất cơ chế kiểm tra hoặc điều chỉnh action của agent tại thời điểm thực thi. Dutta et al. \[9\] nghiên cứu cơ chế kiểm tra action trước và sau khi thực thi trong môi trường CPS mô phỏng; Al Malwi et al. \[10\] đề xuất Runtime Safety Shield nhằm điều chỉnh các unsafe action dựa trên dataset 5G-NIDD; trong khi Safety-Contract Graph MARL \[11\] đưa các ràng buộc vận hành như downtime, false-positive response và chi phí thay đổi firewall vào quá trình ra quyết định trong simulator CAGE Challenge 4\. Tuy nhiên, trong phạm vi các nghiên cứu được khảo sát, các công trình này chưa giải quyết đầy đủ bài toán đặc tả và thực thi các safety constraint chuyên biệt cho firewall trên một gateway có khả năng thực thi filtering rule. Đối với hệ thống firewall, các ràng buộc cần xem xét bao gồm không tác động đến protected host, chỉ chặn đúng một host (/32) thay vì toàn bộ subnet, giới hạn thời gian chặn và chỉ cho phép thay đổi các firewall rule thuộc quyền quản lý. Như vậy, khoảng trống cần giải quyết là thiếu một tập safety constraint được đặc tả riêng cho các action firewall và được thực thi trực tiếp trên firewall gateway.

**G2 – Thiếu đánh giá đối chứng kết hợp kiểm chứng độc lập và hiệu quả vận hành trên firewall gateway**

Một số nghiên cứu đã đánh giá các khía cạnh an toàn và vận hành trong môi trường mô phỏng. Chẳng hạn, Safety-Contract Graph MARL \[11\] báo cáo tỷ lệ vi phạm ngân sách downtime, chi phí downtime và chi phí thay đổi firewall dựa trên các chỉ số của simulator CAGE Challenge 4\. Al Malwi et al. \[10\] cũng báo cáo số unsafe action bị Shield điều chỉnh trong nghiên cứu sử dụng dataset 5G-NIDD. Những kết quả này cho thấy các chỉ số an toàn và tác động vận hành đã được quan tâm. Tuy nhiên, trong phạm vi các nghiên cứu được khảo sát, các đánh giá này dựa trên log và chỉ số của simulator hoặc dataset, nên chưa kiểm chứng độc lập các ràng buộc từ trạng thái firewall thực tế sau khi action được thực thi trên gateway. Do đó, cần có một quy trình đánh giá đối chứng giữa các cấu hình phòng thủ, đồng thời xem xét ba khía cạnh: (i) mức độ vi phạm từng safety constraint được xác định từ trạng thái firewall thực tế; (ii) hiệu quả giảm thiểu tấn công; và (iii) ảnh hưởng đến benign traffic và availability của dịch vụ được bảo vệ. Việc đánh giá đồng thời các khía cạnh này cho phép phân tích trade-off giữa mức độ an toàn khi thực thi và hiệu quả phòng thủ, thay vì chỉ kết luận dựa trên số lượng action bị điều chỉnh hoặc reward mà agent đạt được.

Từ hai khoảng trống trên, đồ án xây dựng và đánh giá SafeRL-Shield, một lớp Rule-based Runtime Action Shield đặt giữa agent PPO và firewall gateway, áp dụng ý tưởng runtime shielding \[12\] cho các action firewall. Shield cho phép, từ chối hoặc thay thế action dựa trên bốn Safety Constraints; một Independent Checker kiểm tra trạng thái firewall sau khi thực thi; và đồ án so sánh ba phương án: static rules, unshielded PPO và shielded PPO.

3. ## **Research Objectives**

### **1.3.1. Research Questions**

Từ các research gaps được xác định tại Mục 1.2, đồ án đặt ra ba câu hỏi nghiên cứu:

RQ1 – Safety Enforcement: Ở mức độ nào Rule-based Runtime Action Shield làm giảm các action vi phạm Safety Constraints (SC1–SC4) so với unshielded PPO, khi được xác minh độc lập trên trạng thái thực thi tại gateway?

RQ2 – Attack Mitigation: Việc Shield can thiệp thông qua các quyết định DENY và SUBSTITUTE ảnh hưởng như thế nào đến khả năng giảm thiểu các cuộc tấn công port scanning, SYN flood và HTTP flood so với unshielded PPO và static rules?

RQ3 – Service Availability and Trade-off: Shield ảnh hưởng như thế nào đến service availability và benign traffic? Trade-off giữa runtime safety, attack mitigation và service availability của ba phương án (static rules, unshielded PPO và shielded PPO) được thể hiện như thế nào?

RQ1 tập trung vào khả năng thực thi các safety constraint và kiểm chứng độc lập; RQ2 và RQ3 đánh giá hiệu quả phòng thủ cũng như ảnh hưởng của Shield đến hoạt động của dịch vụ.

### **1.3.2. Research Objectives**

**Mục tiêu tổng quát**

Đồ án hướng đến thiết kế, hiện thực và đánh giá một lớp Rule-based Runtime Action Shield nhằm kiểm soát các action do RL agent đề xuất trước khi chúng được thực thi trong hệ thống phòng thủ mạng.

Shield được tích hợp giữa agent PPO và tầng thực thi Linux nftables trong một Docker network laboratory cô lập. Mỗi action được kiểm tra theo bốn Safety Constraints và nhận một trong ba quyết định: ALLOW, DENY hoặc SUBSTITUTE.

Thông qua thực nghiệm, đồ án đánh giá khả năng ngăn chặn action không an toàn của Shield, đồng thời phân tích ảnh hưởng của cơ chế này đến hiệu quả giảm thiểu tấn công và service availability. Đồ án tập trung vào việc áp dụng và đánh giá cơ chế Runtime Shielding, không đề xuất thuật toán Reinforcement Learning mới.

**Các mục tiêu cụ thể**

O1 – Xây dựng môi trường thử nghiệm: Xây dựng Docker network laboratory gồm một gateway, một web server, hai máy benign và hai máy attacker, hỗ trợ tạo lưu lượng bình thường và các kịch bản tấn công có thể lặp lại, chủ yếu gồm port scanning, SYN flood và HTTP flood. Đồng thời xây dựng một môi trường mô phỏng theo Gymnasium interface để huấn luyện policy; môi trường này dùng chung đặc tả observation và action với Docker lab. (Hỗ trợ RQ1, RQ2, RQ3)

O2 – Tích hợp RL agent: Tích hợp PPO làm thuật toán RL baseline với action space gồm 17 action rời rạc. Policy được huấn luyện một lần trong môi trường mô phỏng, không có Shield, sau đó được cố định (frozen) và dùng chung cho hai phương án unshielded PPO và shielded PPO. (Hỗ trợ RQ1, RQ2, RQ3)

O3 – Đặc tả Safety Constraints: Đặc tả bốn Safety Constraints nhằm kiểm soát các thuộc tính của action liên quan đến protected host, phạm vi tác động, thời hạn thực thi và quyền quản lý firewall rule. (→ RQ1)

O4 – Hiện thực Runtime Action Shield: Xây dựng Shield để kiểm tra action tại runtime và đưa ra quyết định ALLOW, DENY hoặc SUBSTITUTE. Mỗi quyết định được gắn Reason Code (mã giải thích lý do quyết định) và ghi nhận thông qua Decision Logger (thành phần lưu lại các quyết định của Shield). Chỉ action cuối cùng được Shield chấp thuận mới được chuyển đến Enforcement Layer (tầng áp dụng thay đổi lên firewall). (→ RQ1; hỗ trợ đánh giá RQ2, RQ3)

O5 – Đánh giá hiệu quả phòng thủ: So sánh ba phương án static rules, unshielded PPO và shielded PPO. Việc đánh giá tập trung vào khả năng giảm thiểu tấn công, tác động đến benign traffic và service availability. (→ RQ2, RQ3; hỗ trợ so sánh RQ1)

O6 – Xây dựng cơ chế kiểm chứng độc lập: Xây dựng Independent Checker (bộ kiểm tra độc lập với Shield) để xác minh các Safety Constraints trên những action thực sự được thực thi, dựa trên trạng thái nftables đọc trực tiếp từ gateway. Kết quả kiểm tra được dùng để đo lường mức độ vi phạm và đánh giá hiệu quả can thiệp của Shield. (→ RQ1)

O1 và O2 cung cấp nền tảng triển khai và đánh giá cho cả ba câu hỏi nghiên cứu. O3 xác định tiêu chí an toàn, O4 hiện thực cơ chế can thiệp, O5 và O6 lần lượt đánh giá hiệu quả phòng thủ và kiểm chứng độc lập. Về ánh xạ với các research gaps tại Mục 1.2: G1 được giải quyết bởi O3 và O4; G2 được giải quyết bởi O5 và O6.

4. ## **Significance of the Study**

Đồ án đóng góp ba nội dung cụ thể cho hướng Runtime Shielding trong phòng thủ mạng dựa trên RL:

(1) Thiết kế bốn Safety Constraints (SC1–SC4) và Shield ALLOW/DENY/SUBSTITUTE, hiện thực trên nftables tại gateway, mỗi quyết định kèm Reason Code (→ RQ1).

(2) Phương pháp Independent Checker, đọc trạng thái nftables thực tế tại gateway để kiểm tra SC1–SC4 trên rule được áp dụng và đối chiếu với quyết định của Shield, thay vì dựa vào log tự ghi nhận của Shield (→ RQ1).

(3) Số liệu đối chứng giữa static rules, unshielded PPO và shielded PPO về trade-off giữa mức độ thực thi safety, hiệu quả giảm thiểu tấn công và service availability trong lab quy mô nhỏ (→ RQ2, RQ3).

Các phương pháp Safe RL \[13\], tiêu biểu là CPO \[14\], đưa safety constraint vào quá trình tối ưu policy. Runtime shielding \[12\] thuộc hướng khác: đặt một lớp kiểm tra giữa agent và môi trường để xử lý action tại thời điểm thực thi. Post-posed shield trong \[12\] ghi đè action do agent chọn bằng một action an toàn, nên được đặt sau agent mà không đòi hỏi sửa policy. Đồ án áp dụng dạng rule-based của hướng này vào phòng thủ mạng, nên đóng góp nằm ở cách hiện thực và đánh giá, không nằm ở thuật toán RL.

Việc tách huấn luyện policy khỏi Shield lúc chạy cho phép trả lời riêng hai câu hỏi: policy có đạt reward cao hay không, và các action policy đề xuất có đáp ứng safety constraints khi thực thi hay không. Câu hỏi thứ hai được trả lời qua RQ1; hiệu quả phòng thủ và availability được đánh giá qua RQ2 và RQ3.

Trong phạm vi một lab quy mô nhỏ, kết quả có thể làm tài liệu tham khảo ban đầu cho việc thiết kế các hệ thống phòng thủ tự động có cơ chế kiểm soát action; phạm vi áp dụng được giới hạn tại Mục 1.5.

### **1.4.2. Ý nghĩa thực tiễn**

Trong hệ thống phòng thủ mạng tự động, một action có thể giúp ngăn chặn tấn công nhưng đồng thời gây ảnh hưởng đến người dùng hợp lệ hoặc dịch vụ quan trọng.

Runtime Action Shield giảm rủi ro này thông qua bốn Safety Constraints. Khi action vi phạm ràng buộc, Shield từ chối (DENY) hoặc thay bằng một action ít tác động hơn nhưng vẫn tuân thủ ràng buộc (SUBSTITUTE).

Các ràng buộc và danh sách rule có thể điều chỉnh theo yêu cầu vận hành mà không cần huấn luyện lại policy. Về nguyên tắc, cùng một Shield có thể đặt sau nhiều policy khác nhau.

Reason Code và Decision Logger ghi lại action gốc, action cuối cùng và lý do can thiệp của từng quyết định, giúp người vận hành truy vết nguyên nhân khi xảy ra chặn nhầm hoặc bỏ sót tấn công.

5. ## **Scope and Limitations**

### **1.5.1. Phạm vi nghiên cứu**

Đồ án tập trung vào hệ thống phòng thủ mạng ở tầng mạng trong một môi trường Docker cô lập, gồm một gateway sử dụng Linux nftables, một web server được bảo vệ, hai máy benign và hai máy attacker. Agent sử dụng PPO làm thuật toán RL baseline với action space gồm 17 action rời rạc. Các action được thực thi thông qua gateway. Policy PPO được huấn luyện một lần trong môi trường mô phỏng tuân theo Gymnasium interface, không có Shield. Sau đó policy được cố định (frozen) và đánh giá trong Docker lab ở hai cấu hình có và không có Shield cùng với phương án static rules. Môi trường mô phỏng và Docker lab dùng chung đặc tả observation và action. Nếu còn thời gian, đồ án bổ sung một phương án đối chứng RL có action masking (MaskablePPO) để so sánh với shielded PPO; phương án này nằm ngoài ba phương án chính.

Các kịch bản tấn công chính gồm port scanning, SYN flood và HTTP flood. Brute-force và Slowloris nằm ngoài bộ kịch bản chính và chỉ được thử nghiệm bổ sung nếu còn thời gian. Kịch bản đối chứng cho SC2 gồm một máy attacker và một máy benign cùng nằm trong subnet /24, với lưu lượng của cả hai đi qua gateway. Kịch bản này cho thấy rủi ro khi một action tác động đến toàn bộ subnet có thể chặn nhầm máy benign cùng lúc với máy tấn công.

Runtime Action Shield sử dụng phương pháp rule-based với bốn Safety Constraints:

* **SC1 – Protected Host:** không được thực hiện block, rate-limit hoặc cô lập đối với địa chỉ của web server được bảo vệ.  
* **SC2 – Scope:** action block và rate-limit chỉ tác động đến một địa chỉ IPv4 (/32), không tác động đến một dải địa chỉ rộng hơn.  
* **SC3 – Duration:** action block và rate-limit có thời hạn tối đa theo cấu hình, với giá trị dự kiến là 60 giây.  
* **SC4 – Managed Rules:** chỉ được gỡ firewall rule thuộc quyền quản lý của agent hoặc hệ thống; nếu không xác minh được quyền quản lý rule, action bị từ chối.

Shield hỗ trợ ba quyết định ALLOW, DENY và SUBSTITUTE, được giải thích bằng Reason Codes và ghi nhận qua Decision Logger. SUBSTITUTE không chọn mục tiêu mới: Shield chỉ thu hẹp phạm vi hoặc thời hạn của action do agent đề xuất, ví dụ chuyển block /24 chứa nguồn mà action nhắm tới thành block /32 của chính nguồn đó.

Đồ án đánh giá ba phương án static rules, unshielded PPO và shielded PPO qua ba nhóm chỉ số: Safety Enforcement (→ RQ1), Attack Mitigation (→ RQ2) và Service Availability (→ RQ3). Trade-off giữa ba nhóm được tổng hợp tại RQ3. Independent Checker đọc ruleset thực tế từ gateway, kiểm tra SC1–SC4 trên rule được áp dụng và đối chiếu với quyết định của Shield để đo nhóm Safety Enforcement.

Availability không được dùng làm ràng buộc kiểm tra trước từng action, vì đây là hệ quả sau khi action được thực thi. Thay vào đó, availability được đo như một nhóm chỉ số đánh giá (RQ3).

### **1.5.2. Giới hạn nghiên cứu**

Do được triển khai trong môi trường Docker có quy mô nhỏ, kết quả thực nghiệm chưa đại diện đầy đủ cho mạng doanh nghiệp hoặc môi trường production. Shield chỉ kiểm tra các thuộc tính của action theo bốn Safety Constraints đã xác định, không tự phân loại một địa chỉ IP là attacker hay benign. Vì vậy, một máy benign vẫn có thể bị chặn nếu action nhắm đến máy đó đáp ứng các safety constraint.

Bên cạnh đó, việc action đáp ứng bốn Safety Constraints không đồng nghĩa với việc dịch vụ luôn duy trì availability. Một action hợp lệ theo các ràng buộc vẫn có thể ảnh hưởng đến người dùng hợp lệ. Tính an toàn của hệ thống còn phụ thuộc vào việc Enforcement Layer thực thi chính xác action cuối cùng mà Shield đưa ra. Do đó, cần kiểm tra trạng thái thực tế từ gateway thay vì chỉ dựa vào log của Shield. Đây là lý do availability được đo như một chỉ số riêng, không phải một safety constraint.

Policy được huấn luyện không có Shield một cách có chủ đích, nhằm cô lập ảnh hưởng của Shield và cho phép thay đổi rule mà không phải huấn luyện lại. Hệ quả là agent không nhận biết các quyết định DENY hoặc SUBSTITUTE, nên có thể lặp lại action đã bị từ chối. Đồng thời, state distribution khi triển khai có thể khác khi huấn luyện, vì Shield làm thay đổi action thực thi. Do huấn luyện trong mô phỏng và đánh giá trong Docker lab, khoảng chênh lệch giữa hai môi trường vẫn còn tồn tại. Huấn luyện với Shield in the loop là hướng mở rộng.

Cuối cùng, đồ án không phát triển thuật toán RL mới, không thực hiện formal verification toàn diện và không đánh giá trên mạng doanh nghiệp thực tế. Rule-based Shield chỉ bảo đảm trong phạm vi các rule đã đặc tả, không có formal guarantee như shield được synthesize từ formal specification.

Về threat model, kịch bản tấn công không thích nghi với Shield và giả định nguồn tấn công không spoof địa chỉ IP nguồn. Nếu tấn công dùng spoofed IP, việc chặn theo /32 có thể không hiệu quả hoặc chặn nhầm địa chỉ không liên quan.

Về thống kê, kết quả dựa trên số seed và số episode hữu hạn trong lab quy mô nhỏ; số lần chạy cụ thể được nêu tại Chapter 4\.

Về thời hạn chặn, do SC3 giới hạn thời hạn, một đợt tấn công kéo dài có thể quay lại sau khi rule hết hạn. Đây là một phần của trade-off giữa an toàn và giảm thiểu tấn công.

Thời hạn chặn tối đa 60 giây và ngưỡng availability 95% là tham số dự kiến. Availability được định nghĩa tại Mục 3.x (ví dụ tỷ lệ request hợp lệ thành công tới web server). Các giá trị này sẽ được chốt cùng cơ sở lựa chọn trước khi chạy thực nghiệm chính thức.

6. ## **Thesis Structure**

Báo cáo được tổ chức thành sáu chương:

* Chapter 1 – Introduction: Bối cảnh, vấn đề, câu hỏi nghiên cứu, mục tiêu, ý nghĩa, phạm vi và giới hạn.  
* Chapter 2 – Literature Review: Kiến thức nền (RL, PPO, Action Masking), RL trong phòng thủ mạng, Safe RL và Runtime Shielding; từ đó xác định research gaps và đóng góp của đồ án.  
* Chapter 3 – Methodology: Môi trường thử nghiệm (Docker lab và môi trường mô phỏng để huấn luyện), action space, Safety Constraints, Runtime Action Shield, Independent Checker và phương pháp đánh giá.  
* Chapter 4 – Experiments and Results: Thiết lập thực nghiệm và kết quả so sánh ba phương án, theo ba câu hỏi nghiên cứu RQ1–RQ3.  
* Chapter 5 – Discussion: Thảo luận kết quả theo từng RQ, hạn chế và các yếu tố ảnh hưởng độ tin cậy.  
* Chapter 6 – Conclusion and Future Work: Tổng kết, trả lời các RQ và hướng phát triển.

# **Literature Review**

1. ## **Theoretical Background and Review of Previous Studies**

   ### **2.1.1. Reinforcement Learning, PPO, and Action Masking** 

**a. Reinforcement Learning và Markov Decision Process**

Reinforcement Learning (RL) là bài toán trong đó một agent tương tác lặp lại với môi trường. Tại mỗi bước thời gian t, agent quan sát trạng thái st, chọn action at, nhận reward rt+1 và môi trường chuyển sang trạng thái st+1 \[15\]. Agent không được cho biết action nào là “đúng”; nó chỉ nhận tín hiệu reward và phải tự học cách hành động để tối đa hóa tổng reward tích lũy.

Khung toán học chuẩn của RL là Markov Decision Process (MDP), được biểu diễn bởi bộ năm thành phần (S, A, P, R, γ), gồm state space S, action space A, transition probability P(s′\|s,a), reward function R và discount factor γ ∈ \[0,1) \[15\]. Markov property nghĩa là trạng thái hiện tại chứa đủ thông tin để mô tả sự chuyển tiếp sang trạng thái kế tiếp mà không cần toàn bộ lịch sử. Một policy π(a\|s) là phân phối xác suất trên action space tại mỗi trạng thái. Mục tiêu của agent là tìm policy làm cực đại expected return:

Gt \= rt+1 \+ γ·rt+2 \+ γ2·rt+3 \+ … \= ∑k=0∞ γk·rt+k+1

J(π) \= Eπ\[ G0 \]

Discount factor γ cân bằng giữa reward ngắn hạn và dài hạn. Trong phòng thủ mạng, γ lớn giúp agent tính đến hậu quả kéo dài của một quyết định, chẳng hạn một firewall rule vẫn còn hiệu lực trong nhiều bước sau khi được áp dụng.

Trong thực tế, agent phòng thủ mạng chỉ quan sát telemetry tổng hợp như tốc độ gói tin, số kết nối mới hoặc tỷ lệ request thành công, thay vì toàn bộ trạng thái mạng. Do đó, bài toán có thể được xem là một Partially Observable Markov Decision Process (POMDP). Việc bổ sung các đại lượng tích lũy theo thời gian vào observation, chẳng hạn số lần vượt ngưỡng trong một khoảng thời gian gần nhất hoặc trạng thái các rule đang được áp dụng, có thể giúp observation chứa thêm thông tin về lịch sử. Cách ánh xạ các thành phần MDP vào đề tài được trình bày tại Mục 3.x.

**b. Value function, policy gradient và actor-critic**

**b.1. Value function và Bellman equation**

State-value function Vπ(s) và action-value function Qπ(s,a) lần lượt biểu diễn expected return khi agent tuân theo policy π, bắt đầu từ trạng thái s, hoặc từ trạng thái s sau khi thực hiện action a:

Vπ(s) \= Eπ\[ Gt \| st \= s \]

Qπ(s,a) \= Eπ\[ Gt \| st \= s, at \= a \]

Các hàm này thỏa Bellman equation, biểu diễn giá trị của một trạng thái thông qua reward tức thời và giá trị kỳ vọng của trạng thái kế tiếp \[15\]:

Vπ(s) \= Eπ\[ rt+1 \+ γ·Vπ(st+1) \| st \= s \]

Các phương pháp value-based như SARSA, Q-learning và DQN ước lượng Q để lựa chọn action. Ngược lại, phương pháp policy-based học trực tiếp policy có tham số πθ(a\|s). Đề tài sử dụng phương pháp policy-based, kết hợp với một critic Vφ(s) để ước lượng giá trị trạng thái.

**b.2. Policy gradient và actor-critic**

Policy gradient tối ưu mục tiêu J(θ) bằng cách cập nhật tham số policy theo gradient được ước lượng từ các trajectory tương tác. Một dạng thường dùng của policy gradient với advantage là \[15\], \[16\]:

∇θ J(θ) \= E\[ ∇θ log πθ(at \| st) · Ât \]

Trong đó, Ât là ước lượng advantage, thể hiện action at tốt hơn hay kém hơn mức giá trị trung bình tại trạng thái st. Việc sử dụng baseline, thường là V(st), giúp giảm variance của ước lượng gradient mà không làm thay đổi kỳ vọng của nó \[15\]. Khi policy đóng vai trò actor và một mạng riêng học value function làm critic, phương pháp được gọi là actor-critic.

Policy gradient thuần có thể trở nên không ổn định nếu một lần cập nhật làm policy thay đổi quá lớn. PPO được đề xuất nhằm hạn chế vấn đề này, đồng thời cho phép tái sử dụng dữ liệu thu thập được qua nhiều epoch cập nhật \[16\].

**c. Proximal Policy Optimization (PPO)**

**c.1. Động cơ**

Schulman et al. \[16\] chỉ ra những hạn chế của các phương pháp tối ưu policy đương thời: policy gradient thuần có thể kém hiệu quả về dữ liệu và không ổn định khi cập nhật quá lớn; trong khi Trust Region Policy Optimization (TRPO) có cơ chế tối ưu phức tạp hơn và khó kết hợp với một số kiến trúc có dropout hoặc chia sẻ tham số giữa policy và value function. PPO được đề xuất nhằm duy trì sự ổn định trong cập nhật policy nhưng sử dụng first-order optimization đơn giản hơn.

**c.2. Clipped Surrogate Objective**

Gọi probability ratio giữa policy mới và policy dùng để thu thập dữ liệu là ρt(θ) (khác ký hiệu rt trong \[16\] để không trùng với reward):

ρt(θ) \= πθ(at \| st) / πθold(at \| st)

PPO tối đa hóa clipped surrogate objective:

LCLIP(θ) \= Et\[ min( ρt(θ)·Ât , clip(ρt(θ), 1−ε, 1+ε)·Ât ) \]

Trong công thức trên, ε là hyperparameter xác định clipping range.

Khi Ât \> 0, lợi ích từ việc tăng xác suất của action có lợi bị giới hạn ở mức (1+ε)Ât. Khi Ât \< 0, lợi ích từ việc giảm xác suất của action bất lợi bị giới hạn ở mức (1−ε)Ât. Phép lấy giá trị nhỏ hơn giữa hai thành phần tạo ra một pessimistic lower bound của unclipped objective, khiến policy không có động cơ thay đổi xác suất quá xa policy cũ theo hướng làm tăng mục tiêu.

Schulman et al. \[16\] báo cáo rằng trên bảy task MuJoCo, biến thể không clipping và không có penalty đạt normalized score trung bình −0,39, trong khi biến thể clipping với ε \= 0,2 đạt 0,82. Bài báo cũng khảo sát biến thể sử dụng penalty KL thích nghi, trong đó hệ số penalty được điều chỉnh theo mức KL mục tiêu; tuy nhiên, kết quả của biến thể này kém hơn phương pháp clipping.

**c.3. Hàm mục tiêu và Advantage Estimation**

Trong triển khai PPO, hàm loss thường kết hợp clipped surrogate objective, sai số của value function và entropy bonus nhằm khuyến khích khám phá \[16\]. Advantage thường được ước lượng bằng Generalized Advantage Estimation (GAE), sử dụng hệ số λ để cân bằng giữa bias và variance của ước lượng \[17\]:

δt \= rt+1 \+ γV(st+1) − V(st)

Ât \= ∑l=0T−t−1 (γλ)l δt+l

Trong đó, δt là TD error (temporal-difference error), còn λ điều chỉnh mức độ kết hợp giữa các sai số TD ở những bước tiếp theo. T là độ dài trajectory được thu thập trong một lần rollout.

**c.4. Quy trình cập nhật**

Mỗi vòng lặp PPO gồm các bước chính: (1) policy hiện tại thu thập một batch dữ liệu tương tác; (2) tính advantage và target cho value function; (3) tối ưu hàm loss qua nhiều epoch trên các minibatch; và (4) cập nhật policy cũ bằng policy mới. Việc tái sử dụng cùng một batch qua nhiều epoch giúp PPO hiệu quả về dữ liệu hơn policy gradient thuần \[16\]. Tuy nhiên, PPO vẫn là thuật toán on-policy: dữ liệu huấn luyện phải được sinh từ policy hiện tại hoặc một policy đủ gần, do đó cần thu thập dữ liệu mới sau mỗi lần cập nhật.

**c.5. Lý do lựa chọn PPO và giới hạn**

PPO được lựa chọn vì hỗ trợ trực tiếp discrete action space, sử dụng policy stochastic và có triển khai chuẩn trong Stable-Baselines3 \[16\], \[18\]. Trong đồ án, quyết định SUBSTITUTE của Shield dùng ánh xạ tĩnh để thu hẹp phạm vi hoặc thời hạn của action, không dựa vào xác suất do policy sinh ra (Mục 3.x).

Ngoài ra, nếu còn thời gian, phương án đối chiếu RL có masking có thể sử dụng MaskablePPO trong thư viện sb3-contrib \[19\]. Đây là triển khai PPO có hỗ trợ invalid action masking, cho phép sử dụng cùng họ thuật toán với baseline PPO để thuận lợi hơn khi so sánh ảnh hưởng của cơ chế masking.

Một số nghiên cứu phòng thủ mạng cũng sử dụng các phương pháp RL như DQN \[3\]–\[5\] và PPO \[3\]. DQN phù hợp với discrete action space và có lợi thế off-policy, cho phép tái sử dụng dữ liệu từ replay buffer. Tuy nhiên, đề tài không triển khai thí nghiệm so sánh trực tiếp với DQN; do đó, không đưa ra kết luận PPO tốt hơn DQN.

Hai giới hạn cần ghi nhận là: (i) bài báo PPO gốc đánh giá thuật toán trên các bài toán điều khiển và game Atari, không trực tiếp kiểm chứng trong bài toán an toàn hoặc an ninh mạng; và (ii) tính on-policy làm tăng chi phí thu thập dữ liệu khi huấn luyện trên môi trường có tốc độ tương tác chậm. Vì vậy, policy được huấn luyện một lần trong môi trường mô phỏng, sau đó được cố định (frozen) và chuyển sang đánh giá trong Docker lab như trình bày tại Mục 3.x.

**d. Stable-Baselines3 và Gymnasium**

Stable-Baselines3 (SB3) là thư viện triển khai các thuật toán RL model-free cho một agent, gồm A2C, PPO, DDPG, SAC, TD3, HER và DQN, với unified interface, hỗ trợ ghi log, callback và vectorized environment \[18\]. Raffin et al. nhấn mạnh rằng kết quả RL có thể bị ảnh hưởng đáng kể bởi các chi tiết triển khai, do đó cần sử dụng baseline đáng tin cậy và ghi nhận đầy đủ cấu hình thí nghiệm \[18\]. Để hỗ trợ reproducibility, đề tài ghi lại phiên bản thư viện, lưu cấu hình huấn luyện cùng mô hình, đặt seed cho từng lần chạy và thực hiện nhiều lần chạy với seed độc lập; kết quả được báo cáo bằng mean và standard deviation.

Gymnasium \[20\] định nghĩa interface chuẩn cho môi trường RL. Hàm reset trả về observation ban đầu và thông tin bổ sung; hàm step(action) trả về observation mới, reward, hai cờ terminated và truncated, cùng thông tin info. Trong đó, terminated biểu thị episode kết thúc theo điều kiện của môi trường, còn truncated biểu thị episode kết thúc do giới hạn bên ngoài, chẳng hạn giới hạn số bước. Interface chuẩn này cho phép sử dụng cùng một policy trên môi trường mô phỏng và Docker lab, miễn là hai môi trường dùng chung đặc tả observation và action.

**e. Action Masking**

**e.1. Cơ chế Invalid Action Masking**

Invalid Action Masking xử lý tình huống một số action không hợp lệ tại một trạng thái cụ thể. Cơ chế này can thiệp vào đầu ra của policy bằng cách gán logit của các action không hợp lệ thành một giá trị âm rất lớn trước khi áp dụng softmax, khiến xác suất lựa chọn chúng gần bằng không \[21\]:

l′i \= li nếu action i hợp lệ trong trạng thái s

l′i \= −M (M rất lớn) nếu action i không hợp lệ

π′(· \| s) \= softmax(l′)

Huang và Ontañón \[21\] chứng minh rằng khi masking được áp dụng nhất quán trong quá trình lấy mẫu và tính gradient, policy sau masking vẫn có thể được tối ưu bằng policy gradient hợp lệ. Gradient tương ứng với các logit bị che bằng không, do các action này không còn xác suất được lựa chọn.

**e.2. Kết quả thực nghiệm của Huang và Ontañón**

Huang và Ontañón \[21\] đánh giá invalid action masking trên game real-time strategy μRTS, sử dụng PPO với bốn seed và các map size 4×4, 10×10, 16×16 và 24×24. Nghiên cứu so sánh bốn chiến lược xử lý action không hợp lệ: (1) invalid action penalty, tức phạt reward khi agent chọn action không hợp lệ; (2) invalid action masking, tức che các lựa chọn không hợp lệ trước khi lấy mẫu; (3) naive invalid action masking, tức lấy mẫu từ phân phối đã che nhưng tính gradient theo phân phối chưa che; và (4) masking removed, tức huấn luyện có mask nhưng bỏ mask khi đánh giá.

Kết quả cho thấy invalid action masking mở rộng tốt khi số lượng action không hợp lệ tăng, trong khi phương pháp phạt action sai gặp khó khăn khi map size lớn hơn. Với masking removed, agent vẫn thực hiện được một phần nhiệm vụ sau khi bỏ mask, nhưng hiệu năng suy giảm khi map size tăng và số action không hợp lệ được thực hiện cũng tăng. Đối với naive invalid action masking, KL divergence giữa policy cũ và policy mới tăng đáng kể; thời gian hội tụ cũng biến động mạnh hơn khi map size tăng \[21\].

Các kết quả này đến từ miền trò chơi với đặc điểm action space khác biệt, nên chỉ cung cấp bài học thiết kế và không thể được xem là kết quả đã kiểm chứng cho action space của đề tài (17 action).

**e.3. Phân biệt Invalid Action và Unsafe Action**

Cần phân biệt action không hợp lệ (invalid action) với action không an toàn (unsafe action). Bảng 2.1 trình bày sự khác biệt giữa hai khái niệm.

Bảng 2.1. Phân biệt invalid action và unsafe action

| Tiêu chí | Invalid action | Unsafe action |
| ----- | ----- | ----- |
| Ví dụ | Gỡ chặn một nguồn chưa bị chặn | Cô lập web server; chặn cả dải /24; đặt thời hạn chặn vượt mức tối đa |
| Khả năng thực thi | Vô nghĩa hoặc không có tác dụng | Có thể thực thi nhưng vi phạm ràng buộc vận hành |
| Nguồn gốc | Phát sinh từ rule hợp lệ của môi trường | Phát sinh từ security policy và safety constraint |
| Cách xử lý thường dùng | Action masking hoặc xử lý bằng logic môi trường | Runtime action shield hoặc cơ chế kiểm soát an toàn khác |

Nguồn: Tổng hợp của nhóm.

Action masking thường được sử dụng để loại bỏ các lựa chọn không hợp lệ đã được xác định theo trạng thái môi trường. Trong khi đó, unsafe action vẫn có thể thực thi về mặt kỹ thuật nhưng gây ảnh hưởng không mong muốn đến hệ thống, chẳng hạn làm gián đoạn dịch vụ hợp lệ hoặc vi phạm giới hạn vận hành. Tuy nhiên, masking cũng có thể mã hóa một số safety constraint đã biết trước và có thể xác định từ trạng thái hiện tại. Khả năng này được xem xét khi so sánh Action Masking và Runtime Action Shield tại Mục 2.1.3.

### **2.1.2. Reinforcement Learning for Network Defense**

**a. Tổng quan ứng dụng RL trong ACND**

Trong lĩnh vực Autonomous Cyber Network Defence (ACND), Reinforcement Learning (RL) và Deep Reinforcement Learning (DRL) ngày càng được nghiên cứu như những phương pháp hỗ trợ tự động hóa các quyết định phòng thủ mạng. Các phương pháp này cho phép agent điều chỉnh chiến lược dựa trên phản hồi từ môi trường, hướng đến thực hiện những nhiệm vụ như phát hiện mối đe dọa, phản ứng trước các cuộc tấn công và điều chỉnh security policy. Nguyen và Reddi \[2\] đã thực hiện một survey về các ứng dụng DRL trong lĩnh vực Cybersecurity, cho thấy tiềm năng của phương pháp này trong nhiều bài toán bảo mật đòi hỏi khả năng thích ứng trước những thay đổi của môi trường mạng.

Ở góc độ ACND, Vyas et al. \[1\] thực hiện một systematic review, khảo sát các agent phòng thủ (Blue agent), agent tấn công (Red agent) và các môi trường cyber operations, đồng thời đánh giá những tiến bộ và thách thức trong việc phát triển các agent có khả năng tự động thực hiện nhiệm vụ phòng thủ. Bên cạnh đó, Foley et al. \[22\] trình bày một nghiên cứu sơ bộ về việc sử dụng RL để tự động hóa các quyết định phòng thủ trong môi trường mạng mô phỏng, với các agent phòng thủ (Blue agent) phải ứng phó trước những cuộc tấn công do các agent tấn công (Red agent) thực hiện.

Các nghiên cứu cho thấy RL có tiềm năng hỗ trợ tự động hóa hoạt động phòng thủ mạng. Tuy nhiên, Vyas et al. \[1\] cũng chỉ ra những thách thức còn tồn tại liên quan đến khả năng thích ứng trước các mối đe dọa thay đổi, explainability của quyết định và việc xây dựng môi trường huấn luyện đủ thực tế. Những vấn đề này gợi ý rằng việc phát triển một hệ thống phòng thủ tự động không chỉ cần quan tâm đến hiệu quả ra quyết định mà còn phải xem xét độ tin cậy của agent trong quá trình vận hành.

**b. RL trong quản lý firewall động và giảm thiểu tấn công DDoS**

Một hướng ứng dụng quan trọng của RL trong network defense là tự động điều chỉnh các cơ chế lọc lưu lượng và security policy để ứng phó với những mối đe dọa thay đổi theo thời gian. Heseding \[5\] và Ahmad \[4\] thể hiện hướng tiếp cận này trong hai nhiệm vụ khác nhau: giảm thiểu tấn công volumetric DDoS và quản lý firewall động. Cụ thể, Heseding \[5\] kết hợp RL với phương pháp Hierarchical Heavy Hitters nhằm hỗ trợ điều chỉnh mức aggregation của các filtering rule trong ingress filtering, qua đó giảm thiểu lưu lượng tấn công DDoS. Nghiên cứu này được trình bày dưới dạng poster tại PhD Forum, với kết quả ban đầu được đánh giá trong kịch bản lưu lượng mô phỏng. Trong khi đó, Ahmad \[4\] nghiên cứu sử dụng DRL để điều chỉnh firewall rule dựa trên trạng thái lưu lượng mạng và kết quả anomaly detection.

Mở rộng phạm vi ứng dụng sang môi trường cloud computing, Saqib et al. \[3\] đề xuất sử dụng DRL để quản lý và điều chỉnh các security policy, bao gồm firewall rule và Identity and Access Management (IAM). Nghiên cứu này cho thấy RL không chỉ có tiềm năng hỗ trợ kiểm soát lưu lượng mạng mà còn có thể tự động hóa việc quản lý security policy trên hạ tầng cloud.

Nhìn chung, các nghiên cứu trên cho thấy RL có khả năng hỗ trợ tự động hóa việc điều chỉnh các cơ chế bảo vệ trong nhiều môi trường và tình huống khác nhau. Tuy nhiên, việc cho phép agent chủ động thay đổi firewall rule hoặc security policy cũng đặt ra yêu cầu về tính an toàn của action được thực thi. Một quyết định không phù hợp, dù hợp lệ về mặt cấu hình, vẫn có thể vô tình chặn benign traffic hoặc làm gián đoạn các dịch vụ đang hoạt động. Đây là vấn đề cần được xem xét khi thiết kế cơ chế thực thi các quyết định phòng thủ tự động.

**c. Simulation và emulation trong huấn luyện và đánh giá agent**

Khả năng đánh giá agent trong những môi trường đa dạng và gần với điều kiện vận hành thực tế là một vấn đề quan trọng đối với nghiên cứu ACND. Molina-Markham et al. \[23\] nhấn mạnh sự cần thiết của việc xây dựng các môi trường đánh giá có khả năng phản ánh nhiều cấu hình mạng, mục tiêu bảo mật và tình huống tấn công khác nhau. Hướng nghiên cứu này cho thấy việc đánh giá agent trong một kịch bản cố định chưa đủ để phản ánh khả năng thích ứng của hệ thống trước những điều kiện thay đổi.

Bên cạnh việc đa dạng hóa môi trường mô phỏng, một số nghiên cứu đã kết hợp simulation và emulation nhằm thu hẹp khoảng cách giữa quá trình huấn luyện và điều kiện vận hành thực tế. Hammar \[24\] phát triển nền tảng Cyber Security Learning Environment (CSLE), hỗ trợ cả hai môi trường. Trong đó, simulation được sử dụng để huấn luyện các chiến lược bảo mật, còn emulation cung cấp môi trường đánh giá và tinh chỉnh những chiến lược đã học. Tương tự, Nguyen Thanh Cong \[6\] trong luận văn thạc sĩ tại Japan Advanced Institute of Science and Technology (JAIST) nghiên cứu ứng dụng Multi-agent Reinforcement Learning trong phòng thủ mạng. Nghiên cứu mở rộng NASim cho môi trường mô phỏng và triển khai thử nghiệm trên máy ảo Ubuntu với Snort IDS, iptables và Docker-based decoys nhằm đánh giá hoạt động của agent trong điều kiện gần với hệ thống thực tế hơn.

Đáng chú ý, trong triển khai của \[6\], agent phòng thủ có thể chặn một địa chỉ IP hoặc cả một subnet thông qua iptables; việc chặn nhầm máy benign được xử lý bằng cách phạt trong reward function. Cách tiếp cận này định hướng agent trong quá trình huấn luyện, nhưng trong phần mô tả được khảo sát không thấy một bước kiểm tra riêng trước khi action được thực thi.

Các nghiên cứu này cho thấy simulation và emulation đóng vai trò quan trọng trong việc phát triển và đánh giá RL agent. Simulation hỗ trợ huấn luyện trong môi trường có thể kiểm soát, trong khi emulation cho phép kiểm chứng chiến lược trong một hệ thống ảo hóa có các thành phần và hành vi mạng gần với hạ tầng mục tiêu hơn.

**d. Đánh giá độ tin cậy của RL agent và các thách thức về an toàn tại runtime**

Bên cạnh hiệu quả phòng thủ, độ tin cậy và khả năng tổng quát hóa là những yếu tố quan trọng khi đánh giá khả năng triển khai RL agent trong môi trường thực tế. Morris et al. \[7\] đề xuất một quy trình Test & Evaluation cho các agent phòng thủ mạng tự chủ và minh họa trên các agent của CAGE Challenge 2 trong môi trường CybORG. Ở mục 4.1–4.2 (Hình 7–8, Bảng A1–A2), một agent có mean total reward tốt hơn agent còn lại nhưng đạt điểm thấp hơn ở tiêu chí MSC2 (bảo vệ operational server). Kết quả này cho thấy hiệu quả của agent không nên chỉ được đánh giá thông qua tổng reward mà cần kết hợp các chỉ số phản ánh trực tiếp kết quả phòng thủ và tác động của action đến hệ thống. Những vấn đề này cũng phù hợp với các thách thức về độ tin cậy và khả năng triển khai ACND được Vyas et al. \[1\] đề cập.

Một vấn đề cần xem xét là reward function chỉ định hướng hành vi mà agent cần tối ưu trong quá trình huấn luyện, nhưng không đảm bảo mọi action được lựa chọn đều đáp ứng các yêu cầu an toàn của hệ thống. Skalse et al. \[8\] phân tích hiện tượng reward hacking, trong đó agent có thể tối ưu proxy reward nhưng lại làm giảm hiệu quả theo mục tiêu thực sự cần đạt được. Điều này gợi ý rằng nếu reward function không phản ánh đầy đủ các mục tiêu bảo vệ, agent vẫn có thể học được những hành vi tối ưu reward nhưng gây ra tác động không mong muốn khi thực thi. Bên cạnh đó, action masking (Mục 2.1.1) có thể giới hạn action set dựa trên các điều kiện được xác định trước \[21\]. Tuy nhiên, khả năng bảo vệ của phương pháp phụ thuộc vào phạm vi và mức độ đầy đủ của những điều kiện được sử dụng để lọc action.

Từ những vấn đề trên, có thể thấy hiệu quả phòng thủ và tính an toàn khi thực thi là hai khía cạnh cần được xem xét riêng biệt. Một agent có thể học được policy mang lại hiệu quả phòng thủ tốt, nhưng điều đó không đồng nghĩa với việc mọi action được đề xuất đều phù hợp với các yêu cầu bảo vệ của hệ thống. Vì vậy, bên cạnh việc cải thiện policy và quá trình huấn luyện, cần xem xét một cơ chế kiểm tra an toàn tại thời điểm thực thi (runtime), nhằm đánh giá các action do agent đề xuất trước khi chúng tác động đến hệ thống. Đây là cơ sở để nghiên cứu các phương pháp Safe RL, đặc biệt là runtime shielding, được trình bày trong Mục 2.1.3.

1. **Safe Reinforcement Learning and Runtime Shielding** 

**a. Safe Reinforcement Learning**

Như đã trình bày tại Mục 2.1.1, mục tiêu của RL là tối đa hóa tổng reward dài hạn, và reward cao không đảm bảo mọi action đều an toàn. Safe Reinforcement Learning (Safe RL) nghiên cứu cách xây dựng policy vừa học hiệu quả, vừa đáp ứng yêu cầu an toàn trong quá trình huấn luyện hoặc triển khai \[13\].

Theo cách phân loại trong survey của García và Fernández \[13\], các phương pháp Safe RL chia thành hai hướng: modifying the optimization criterion, tức đưa risk hoặc constraint vào mục tiêu học; và modifying the exploration process, tức dùng tri thức sẵn có để hạn chế việc thử các action nguy hiểm. Cả hai hướng đều tác động vào quá trình học, nên không nhất thiết đảm bảo mọi action riêng lẻ mà agent chọn đều an toàn khi triển khai.

**b. Constrained RL và CPO**

Constrained RL là hướng trong đó agent vừa tối đa hóa reward, vừa giữ cost trong giới hạn cho trước. Constrained Policy Optimization (CPO) của Achiam et al. \[14\] là phương pháp tiêu biểu: policy được cập nhật trong quá trình huấn luyện để reward tăng trong khi vi phạm cost constraint được kiểm soát qua các vòng cập nhật.

Trong phạm vi bài báo \[14\], CPO điều chỉnh policy qua các vòng huấn luyện và đặt constraint lên expected cost. Phương pháp này không được thiết kế để kiểm tra từng action cụ thể trước khi thực thi trên hệ thống. Vì vậy, CPO và Runtime Action Shield có thể bổ sung cho nhau: CPO tác động vào việc học policy, còn Shield tác động vào từng action khi triển khai.

**c. Runtime shielding và công trình của Alshiekh et al.**

Shielding do Alshiekh et al. đề xuất \[12\] đặt một lớp shield giữa agent và môi trường. Shield kiểm tra action do agent đề xuất dựa trên safety specification được viết dưới dạng formal specification, rồi chặn hoặc thay action nếu action vi phạm. Theo \[12\], có hai dạng: preemptive shielding, giới hạn action set trước khi agent chọn; và post-posed shielding, để agent chọn action trước rồi mới kiểm tra và can thiệp nếu cần.

Theo \[12\], shield được synthesize từ safety specification viết bằng temporal logic và một abstraction của môi trường, và có thể đưa ra safety guarantee khi môi trường thực tế tuân theo abstraction đó. Chi phí của cách tiếp cận này nằm ở việc xây dựng specification và abstraction: khi hệ thống có nhiều constraint đan xen, việc viết specification và synthesize shield có thể phức tạp (nhận định của nhóm). Trong phạm vi nội dung đã khảo sát, \[12\] không trình bày việc áp dụng cho firewall.

**d. Safety layer và approximate model-based shielding**

Bên cạnh formal shielding, hai công trình sau cho thấy hai cách tiếp cận khác nhau về mức độ học và chi phí của cơ chế an toàn.

*Safety layer.* Dalal et al. \[25\] thêm trực tiếp một safety layer vào policy. Layer này giải analytically một bài toán action correction theo từng state và có closed-form solution, dựa trên giả định smooth dynamics và một linearized model. Công trình tập trung vào continuous action space \[25\]. Khác với Shield của đồ án, safety layer nằm bên trong policy chứ không đứng sau policy.

*Approximate model-based shielding.* Goodall và Belardinelli \[26\] đề xuất AMBS, một look-ahead shield dựa trên model xấp xỉ, không yêu cầu prior knowledge về safety-relevant dynamics của hệ thống và được thử nghiệm trên các game Atari có state-dependent safety label.

Hai công trình này đại diện cho hai hướng khác nhau: Dalal et al. \[25\] đặt cơ chế an toàn bên trong policy, còn AMBS \[26\] kiểm tra look-ahead dựa trên model xấp xỉ. Đồ án chọn một điểm khác: shield dựa trên rule đặt sau policy, không học, không tham gia huấn luyện và có thể cấu hình trực tiếp, đổi lại không có formal guarantee và phụ thuộc chất lượng của tập constraint.

**e. Runtime action checking trong CPS và an ninh mạng**

Một số nghiên cứu gần đây áp dụng ý tưởng kiểm tra action tại runtime cho bài toán an ninh. Dutta et al. \[9\] nghiên cứu cơ chế kiểm tra action trước và sau khi thực thi trong môi trường cyber-physical system (CPS) mô phỏng. Al Malwi et al. \[10\] đề xuất runtime safety shield nhằm điều chỉnh các unsafe action, đánh giá trên dataset 5G-NIDD. Safety-Contract Graph MARL \[11\] đưa các operational constraint như downtime, false-positive response và chi phí thay đổi firewall vào quá trình ra quyết định, đánh giá trong simulator CAGE Challenge 4\.

Các công trình này cho thấy runtime action checking đã được áp dụng cho bài toán an ninh. Tuy nhiên, trong phạm vi các nghiên cứu được khảo sát, chúng được đánh giá trên simulator hoặc dataset, chưa đặc tả và thực thi một tập safety constraint riêng cho action firewall trên gateway có khả năng thực thi filtering rule, và chưa kiểm chứng độc lập từ trạng thái firewall thực tế (Mục 1.2).

**f. Rule-based Runtime Action Shield của đồ án**

Đồ án xây dựng Rule-based Runtime Action Shield theo hướng post-posed shielding \[12\]. Agent PPO được huấn luyện độc lập; sau đó action do agent chọn được Shield kiểm tra trước khi chuyển đến Enforcement Layer. Shield kiểm tra các thuộc tính của action, gồm loại action, mục tiêu, scope, duration và quyền quản lý rule, so với một tập safety constraint đã đặc tả. Shield không cần dynamics model của môi trường và không đưa ra formal guarantee; mức độ an toàn được đo bằng một Independent Checker tách biệt.

So với shielding của \[12\], Shield của đồ án khác ở ba điểm. Thứ nhất, Shield không được synthesize tự động từ formal specification; các constraint được viết trực tiếp dưới dạng rule cấu hình được. Thứ hai, đồ án không xây dựng abstraction của môi trường. Thứ ba, Shield không tham gia huấn luyện: policy được huấn luyện không có Shield, còn Shield chỉ hoạt động khi triển khai. Cách tiếp cận này được kỳ vọng đơn giản hơn và dễ thay đổi cấu hình hơn; đổi lại, Shield chỉ bảo đảm trong phạm vi các rule đã đặc tả.

Kết quả an toàn của Shield vì vậy không phải formal guarantee. Nó phụ thuộc vào chất lượng của bốn Safety Constraints và việc Enforcement Layer thực thi đúng action cuối cùng, đó là lý do cần đo bằng Independent Checker.

**g. Vì sao không chỉ dùng action masking**

Với action space gồm 17 action rời rạc và các constraint xác định được từ thuộc tính của action, một phần constraint về nguyên tắc có thể được mã hóa thành mask. Tuy nhiên, mask can thiệp trực tiếp vào phân phối xác suất của policy và cần được áp dụng nhất quán trong lấy mẫu lẫn tính gradient \[21\]. Trong khi đó, Shield nằm ngoài policy, có thể đặt sau nhiều policy khác nhau mà không thay đổi quá trình huấn luyện. Ngoài ra, khi dùng mask, agent không đề xuất action vi phạm, nên không có sẵn số liệu về tỷ lệ unsafe action mà policy đề xuất; mask cũng không thay action bằng phương án gần nhất và không tự ghi lý do can thiệp. Vì masking vẫn là phương án khả thi, đồ án dùng RL có mask làm phương án đối chiếu tùy chọn.

**h. Tổng kết**

Các hướng trên khác nhau ở vị trí can thiệp trong vòng đời của agent và ở mức bảo đảm. CPO và action masking tác động vào policy hoặc phân phối action trong quá trình học. Formal shielding kiểm tra action dựa trên specification và abstraction. Runtime action checking trong an ninh \[9\]–\[11\] kiểm tra action theo constraint của từng bài toán, trên simulator hoặc dataset. Bảng 2.2 so sánh năm hướng này và vị trí của Rule-based Runtime Action Shield của đồ án.

Bảng 2.2. So sánh các hướng tiếp cận an toàn cho agent RL

| Hướng | Can thiệp ở đâu | Mức bảo đảm | Cần gì | Hạn chế với bài toán này |
| :---- | :---- | :---- | :---- | :---- |
| CPO \[14\] | Trong quá trình học policy | Cost constraint được kiểm soát qua huấn luyện | Cost function được định nghĩa trước; quy trình huấn luyện có constraint | Không được thiết kế để kiểm tra từng action trước khi thực thi; thay đổi constraint thường đòi hỏi huấn luyện lại (nhận định của nhóm) |
| Action masking \[21\] | Trong policy: loại invalid action khỏi phân phối | Không đề xuất action đã bị mask, với constraint mã hóa được | Constraint xác định được từ thuộc tính action; áp dụng nhất quán khi huấn luyện | Không ghi nhận đề xuất vi phạm, không thay thế action, không ghi lý do; chỉ bao phủ constraint mã hóa được |
| Formal shielding \[12\] | Trước (preemptive) hoặc sau (post-posed) khi agent chọn | Có guarantee dưới giả định môi trường tuân theo abstraction | Safety specification (LTL); abstraction của môi trường | Chi phí xây dựng specification và abstraction cho mạng phức tạp; guarantee chỉ đúng khi giả định abstraction đúng |
| Runtime action checking trong an ninh \[9\]–\[11\] | Kiểm tra hoặc điều chỉnh action trong simulator hoặc dataset | Tùy công trình; báo cáo bằng log hoặc chỉ số của simulator hoặc dataset | Constraint riêng cho từng bài toán; simulator hoặc dataset | Trong phạm vi khảo sát: chưa đặc tả safety constraint riêng cho action firewall trên gateway thực; chưa kiểm chứng độc lập từ trạng thái firewall |
| Rule-based Runtime Action Shield (đồ án) | Sau policy, trước Enforcement Layer (post-posed) | Đúng trong phạm vi rule đã đặc tả; không có formal guarantee | Bộ safety rule cấu hình được; Independent Checker; nftables thực thi đúng | Chỉ ngăn vi phạm mà rule mô tả được; action hợp lệ theo rule vẫn có thể ảnh hưởng đến service availability |

Kết quả an toàn của đồ án phụ thuộc vào chất lượng của bốn Safety Constraints và việc Enforcement Layer thực thi đúng action cuối cùng. Đây không phải formal guarantee, và kết quả chỉ có giá trị trong phạm vi lab đã đặc tả.

Trong phạm vi các nghiên cứu được khảo sát, các hướng trên chưa đặc tả và thực thi một tập safety constraint riêng cho action firewall trên gateway thực (G1), và chưa có đánh giá đối chứng kết hợp kiểm chứng độc lập từ trạng thái nftables, attack mitigation và service availability (G2). Đồ án không khẳng định shield dựa trên rule tốt hơn formal shielding; đây là một lựa chọn đánh đổi giữa chi phí xây dựng và mức bảo đảm. Hai gap này được phân tích thêm tại Mục 2.2.

2. ## **Summary of the Literature Review**

Mục này tổng hợp các hướng tiếp cận đã khảo sát ở Mục 2.1 thành hai bảng: Bảng 2.3 so sánh các công trình theo cơ chế an toàn và phạm vi đánh giá, Bảng 2.4 nêu hai research gap (G1, G2) rút ra từ khảo sát và ánh xạ chúng với đóng góp, mục tiêu và câu hỏi nghiên cứu của đồ án.

### **2.2.1. Literature Review Matrix**

Bảng 2.3. Literature Review MatrixGhi chú: N/A là công trình không thuộc bài toán an ninh mạng. "Không thấy" là chưa thấy trong phạm vi các nghiên cứu được khảo sát và phần nội dung đã đọc, không phải khẳng định công trình đó không có. Hàng cuối là thiết kế của đồ án, chưa phải kết quả triển khai hay kiểm thử; kết quả đánh giá sẽ được trình bày ở các chương sau.Từ Bảng 2.3, có thể rút ra ba nhận xét. Thứ nhất, các phương pháp Safe RL tổng quát \[12\], \[14\], \[21\], \[25\], \[26\] cung cấp nhiều 

| Công trình | Môi trường / bài toán | Cơ chế an toàn hoặc trọng tâm | Chạm firewall thực? | Safety constraint riêng cho action firewall? | Kiểm chứng độc lập từ trạng thái firewall? | Đánh giá attack mitigation và service availability? |
| ----- | ----- | ----- | ----- | ----- | ----- | ----- |
| CPO \[14\] | Constrained RL tổng quát | CMDP cost constraint được xử lý qua trust-region policy update; có bảo đảm gần đúng về constraint satisfaction qua các iteration (lúc huấn luyện) | N/A | N/A | N/A | N/A |
| Invalid action masking \[21\] | Policy gradient trong game chiến lược thời gian thực | Mask loại invalid action khỏi phân phối của policy | N/A | N/A | N/A | N/A |
| Formal shielding \[12\] | Môi trường có safety specification (LTL) và abstraction | Shield synthesize từ temporal-logic specification và abstraction của môi trường; có hai dạng preemptive và post-posed | N/A | N/A | N/A | N/A |
| Safety layer \[25\] | Điều khiển với continuous action space | Safety layer trong policy, closed-form solution, giả định smooth dynamics | N/A | N/A | N/A | N/A |
| AMBS \[26\] | Atari có state-dependent safety label | Look-ahead shield dựa trên model xấp xỉ | N/A | N/A | N/A | N/A |
| Dutta et al. \[9\] | Cyber-physical system (simulation) | Kiểm tra action trước và sau khi thực thi bằng constraint satisfiability | Không (simulation) | Không (action là chỉnh ngưỡng, tỷ lệ detector, reimage) | Không thấy | Một phần (đo mitigation; không đo availability trực tiếp) |
| Al Malwi et al. \[10\] | Self-healing IDS cho 5G-IoT; detector dùng dataset 5G-NIDD, thí nghiệm trên Google Colab Pro | CMDP, Q-learning và runtime safety shield chiếu unsafe action sang safe alternative | Không (không báo cáo thực thi trên firewall gateway thực tế) | Không thấy (có operational safety constraint, không đặc tả riêng cho firewall rule) | Không thấy | Một phần (mitigation gain, cumulative reward, Shield Block Count; không có phép đo availability trực tiếp) |
| Safety-Contract Graph MARL \[11\] | CAGE Challenge 4 (simulator) | Operational constraint (downtime budget, false-positive response, firewall change cost) trong quá trình ra quyết định | Không (simulator) | Một phần (có budget cho firewall-change cost, tính từ action trong simulator; không đặc tả SC1–SC4 trên firewall thực tế) | Không thấy | Một phần (security reward, downtime cost, violation rate; các cost là proxy trong simulator) |
| Morris et al. \[7\] | CAGE Challenge 2 trong CybORG (simulator) | Quy trình Test and Evaluation cho RL agent phòng thủ; không có runtime shield | Không (simulator) | Không thấy | Không thấy | Một phần (reward và các MSC, gồm bảo vệ Operational Server và khả năng người dùng hoạt động thành công; trong simulator) |
| Rule-based Runtime Action Shield (đồ án) | Docker lab: firewall gateway thực thi nftables, web server, benign host, attacker host | Rule-based shield post-posed, tức sau policy và trước khi thực thi (ALLOW, DENY, SUBSTITUTE), Decision Logger, Independent Checker | Theo thiết kế (nftables trong Docker lab, không phải production) | Được đặc tả trong thiết kế (SC1–SC4) | Theo thiết kế (Independent Checker đọc trạng thái rule nftables sau khi thực thi; cần xác nhận qua kiểm thử) | Dự kiến đánh giá trong Docker lab, gồm ảnh hưởng lên benign traffic; chưa có kết quả |

cách tiếp cận để kiểm soát unsafe action, nhưng không được thiết kế riêng cho các constraint của action firewall. Thứ hai, các công trình runtime checking trong an ninh \[9\]–\[11\] cho thấy cơ chế kiểm tra và điều chỉnh action tại thời điểm thực thi đã được nghiên cứu. Tuy nhiên, các công trình này được đánh giá trên CPS mô phỏng, trên hệ thống dùng dữ liệu 5G-NIDD hoặc trong simulator CAGE Challenge 4; chưa thấy việc thực thi các safety constraint chuyên biệt cho firewall trên một gateway có firewall thực tế. Thứ ba, trong phạm vi khảo sát, chưa thấy công trình nào đồng thời đặc tả safety constraint riêng cho action firewall, thực thi trực tiếp trên firewall gateway và kiểm chứng độc lập các constraint từ trạng thái firewall sau khi thực thi.

### **2.2.2. Identified Research Gaps** 

Bảng 2.4. Research gap và ánh xạ với đóng góp của đồ án

|  | Nội dung | Căn cứ từ khảo sát | Đóng góp của đồ án | Objective và RQ |
| :---- | :---- | :---- | :---- | :---- |
| **G1** | Thiếu đặc tả và thực thi một tập safety constraint riêng cho action firewall (protected host, scope /32, duration, managed rules) trên gateway có khả năng thực thi firewall rule thực tế trong môi trường thử nghiệm. | Các phương pháp Safe RL tổng quát \[12\], \[14\], \[21\], \[25\], \[26\] không nhắm vào các constraint cụ thể của action firewall. Các công trình runtime checking \[9\]–\[11\] đã đề cập đến kiểm soát an toàn trong phòng thủ mạng; đặc biệt, \[11\] có budget cho firewall change-management. Tuy nhiên, các công trình này được đánh giá trên simulator hoặc dataset; trong phạm vi khảo sát, chưa thấy việc đặc tả và thực thi đồng thời các constraint chuyên biệt như protected host, scope /32, duration và managed rules trên gateway có khả năng thực thi firewall rule thực tế. | Đặc tả bốn Safety Constraints (SC1–SC4); Shield với ba quyết định ALLOW, DENY, SUBSTITUTE; Reason Code và Decision Logger. | O3, O4; RQ1 |
| **G2** | Thiếu đánh giá đối chứng có kiểm soát, kết hợp kiểm chứng độc lập từ trạng thái firewall thực, attack mitigation và ảnh hưởng đến benign traffic (service availability). | Các công trình \[7\], \[9\]–\[11\] đã dùng những chỉ số khác nhau liên quan đến hiệu quả phòng thủ và tác động vận hành. Morris et al. \[7\] dùng các Mission Success Criteria để đánh giá khả năng bảo vệ server và khả năng người dùng hoạt động trong CybORG; Al Malwi et al. \[10\] báo cáo mitigation gain, cumulative reward và số unsafe action bị Shield chiếu sang safe alternative; Safety-Contract Graph MARL \[11\] báo cáo downtime cost và violation rate dựa trên các operational cost proxy trong CAGE Challenge 4\. Tuy nhiên, trong phạm vi khảo sát, chưa thấy công trình nào kết hợp kiểm chứng độc lập từng safety constraint từ trạng thái firewall thực tế sau khi thực thi với đánh giá attack mitigation và service availability trên cùng một firewall lab. | Independent Checker đọc trạng thái nftables; so sánh static rules, unshielded PPO và shielded PPO trong cùng lab; phân tích trade-off. | O5, O6; RQ1–RQ3 |

Hai gap này được xác định trong phạm vi các nghiên cứu đã khảo sát, không phải khẳng định rằng chưa có công trình nào khác. Việc shield dựa trên rule nhẹ và dễ cấu hình là lý do thiết kế của đồ án, không được coi là một gap. Đồ án cũng không khẳng định shield dựa trên rule tốt hơn formal shielding \[12\]: Shield của đồ án không có formal guarantee, đổi lại không cần xây dựng specification và abstraction, và kết quả chỉ có giá trị trong phạm vi lab đã đặc tả.

3. ## **Contribution of Research**

Nghiên cứu không hướng đến việc đề xuất một thuật toán RL mới hay phát triển một phương pháp synthesize shield mới. Thay vào đó, trọng tâm của đồ án là thiết kế, hiện thực và đánh giá một lớp Rule-based Runtime Action Shield nhằm kiểm soát tính an toàn của các action trong hệ thống phòng thủ mạng sử dụng RL. Các đóng góp chính được trình bày theo ba nhóm: hai nhóm đầu giải quyết G1 (O3, O4), nhóm thứ ba giải quyết G2 (O5, O6).

### **2.3.1. Specification of Safety Constraints and Decision Mechanism** 

Đồ án đặc tả bốn Safety Constraints (SC1–SC4) áp dụng cho action space gồm 17 action rời rạc. Các constraint được chuyển thành những điều kiện có thể kiểm tra tự động dựa trên các thuộc tính của action, bao gồm protected host, scope, duration và quyền quản lý rule.

Trên cơ sở đó, cơ chế ra quyết định của Shield được xác định với ba quyết định: ALLOW, DENY và SUBSTITUTE. Trong đó, SUBSTITUTE chỉ cho phép điều chỉnh action theo hướng thu hẹp scope hoặc rút ngắn duration so với đề xuất ban đầu.

Việc chuyển các yêu cầu an toàn thành những điều kiện kiểm tra cụ thể tạo cơ sở cho quá trình hiện thực, kiểm thử và đánh giá tự động, thay vì chỉ dừng lại ở các mô tả định tính.

### **2.3.2. Design of the Rule-based Runtime Action Shield** 

Đồ án thiết kế và hiện thực Rule-based Runtime Action Shield theo hướng post-posed, đặt giữa PPO agent và Enforcement Layer sử dụng nftables. Thành phần này kiểm tra từng action do agent đề xuất, đưa ra quyết định và gắn Reason Code khi có can thiệp.

Bên cạnh đó, Decision Logger được xây dựng để ghi nhận action ban đầu do agent đề xuất, action cuối cùng sau khi Shield xử lý, quyết định (ALLOW, DENY hoặc SUBSTITUTE) và Reason Code tương ứng. Trạng thái thực thi thực tế tại gateway không dựa vào Decision Logger mà được kiểm tra riêng bởi Independent Checker.

Việc lưu thông tin và Reason Code giúp truy vết quá trình xử lý theo từng Safety Constraint. Đồng thời, các rule an toàn có thể được điều chỉnh thông qua cấu hình mà không nhất thiết phải huấn luyện lại policy.

### **2.3.3. Independent Verification and Trade-off Evaluation** 

Đồ án xây dựng Independent Checker như một thành phần kiểm tra độc lập với Shield, nhằm xác minh việc tuân thủ bốn Safety Constraints dựa trên các action thực sự được thực thi tại gateway, đọc từ trạng thái nftables. Mức độ an toàn được đánh giá thông qua ba chỉ số chính:

* **Unsafe Proposal Rate:** tỷ lệ action do agent đề xuất vi phạm ít nhất một Safety Constraint.  
* **Shield Intervention Rate:** tỷ lệ action được Shield can thiệp thông qua quyết định DENY hoặc SUBSTITUTE.  
* **Unsafe Execution Rate:** tỷ lệ action sau khi thực thi vẫn vi phạm một hoặc nhiều Safety Constraints, được Independent Checker xác định từ trạng thái nftables.

Ngoài ra, số lượng vi phạm theo từng Safety Constraint cũng được thống kê nhằm xác định những constraint thường xuyên bị vi phạm.

Hiệu quả của giải pháp được đánh giá bằng cách so sánh ba phương án static rules, unshielded PPO và shielded PPO trong cùng môi trường thử nghiệm, trên ba nhóm chỉ số Safety Enforcement, Attack Mitigation và Service Availability, tương ứng với RQ1–RQ3.

Việc sử dụng Independent Checker giúp đối chiếu mức độ tuân thủ constraint bằng một thành phần tách biệt với Shield, hạn chế sự phụ thuộc hoàn toàn vào log do chính cơ chế kiểm soát tạo ra. Qua đó, kết quả thực nghiệm có cơ sở kiểm chứng độc lập hơn, đồng thời làm rõ trade-off giữa mức độ an toàn, hiệu quả giảm thiểu tấn công và service availability.

### **2.3.4. Summary of Contributions** 

Nhìn chung, các đóng góp của đồ án tập trung vào việc thiết kế và đánh giá cơ chế Runtime Action Shield trong môi trường phòng thủ mạng có action space rời rạc hữu hạn. Những nội dung chính gồm đặc tả các Safety Constraints, xây dựng cơ chế kiểm soát action có Reason Code giải thích lý do can thiệp, triển khai Decision Logger để ghi nhận quyết định, và thiết lập quy trình xác minh, đánh giá độc lập.

Nghiên cứu không mặc định rằng việc bổ sung Shield luôn cải thiện hiệu quả phòng thủ hoặc bảo đảm dịch vụ không bị gián đoạn. Thay vào đó, thông qua thực nghiệm trong phạm vi lab đã xác định, đồ án đo khả năng hạn chế các unsafe action và phân tích trade-off giữa an toàn, hiệu quả giảm thiểu tấn công và service availability.

# **Methodology**

1. ## **Research Design**

   2. ## **Data Collection Methods**

   3. ## **Sampling Data Analysis Techniques**

   4. ## **Limitations of the Methodology**

# **Experimental and Results**

1. ## **Introduction**

   2. ## **Presentation of Data**

   3. ## **Analysis of Results**

   4. ## **Interpretation of Results**

   5. ## **Comparison with Literature**

   6. ## **Implications of the Results**

      # **Discussion**

   1. ## **Restate the Research Problem or Objectives**

   2. ## **Summarize Key Findings**

      # **Conclusion and Future Work**

   1. ## **Conclusion**

   2. ## **Future Work**

**Appendix A If Any**

# **References**

\[1\]	S. Vyas, A. Bolton, V. Mavroudis, and P. Burnap, “Towards the deployment of realistic autonomous cyber network defence: A systematic review,” *ACM Comput. Surv.*, vol. 58, no. 1, Art. no. 5, 2025, doi: 10.1145/3729213.

\[2\]	T. T. Nguyen and V. J. Reddi, “Deep reinforcement learning for cyber security,” *IEEE Trans. Neural Netw. Learn. Syst.*, vol. 34, no. 8, pp. 3779–3795, Aug. 2023, doi: 10.1109/TNNLS.2021.3121870.

\[3\]	M. Saqib, D. Mehta, F. Yashu, and S. Malhotra, “Adaptive security policy management in cloud environments using reinforcement learning,” arXiv:2505.08837, May 2025\.

\[4\]	T. Ahmad, “AI-driven dynamic firewall optimization using reinforcement learning for anomaly detection and prevention,” arXiv:2506.05356, May 2025\.

\[5\]	H. Heseding, “Reinforcement learning-controlled mitigation of volumetric DDoS attacks,” in *Proc. SICHERHEIT 2022*, C. Wressnegger and D. Reinhardt, Eds., Lecture Notes in Informatics (LNI), vol. P-323. Bonn, Germany: Gesellschaft für Informatik, 2022, pp. 237–242, doi: 10.18420/sicherheit2022\_20.

\[6\]	T. C. Nguyen, “Automated cyber defense based on reinforcement learning techniques,” M.S. thesis, Grad. School Adv. Sci. Technol., Japan Adv. Inst. Sci. Technol., Nomi, Japan, 2025\. \[Online\]. Available: [http\://hdl.handle.net/10119/20030](http://hdl.handle.net/10119/20030)

\[7\]	A. Morris, R. Procter, and C. Wallbank, “Evaluating reinforcement learning agents for autonomous cyber defence,” *Appl. AI Lett.*, vol. 6, no. 3, Art. no. e125, 2025, doi: 10.1002/ail2.125.

\[8\]	J. Skalse, N. Howe, D. Krasheninnikov, and D. Krueger, “Defining and characterizing reward gaming,” in *Adv. Neural Inf. Process. Syst. (NeurIPS)*, vol. 35, 2022, pp. 9460–9471.

\[9\]	A. Dutta, E. Al-Shaer, and S. Chatterjee, “Constraints satisfiability driven reinforcement learning for autonomous cyber defense,” in *Proc. Int. Conf. Autonomous Intell. Cyber-Defence Agents (AICA)*, 2021, arXiv:2104.08994.

\[10\]	W. Al Malwi, F. Asiri, N. Alturki, N. Alnazzawi, D. Kasimatis, and N. Pitropakis, “Safety-aware reinforcement learning for self-healing intrusion detection in 5G-enabled IoT networks,” *Comput. Mater. Continua*, vol. 87, no. 2, Art. no. 88, 2026, doi: 10.32604/cmc.2026.074274.

\[11\] 	J. L. L. de Jesus Silva, “Safety-contract graph multi-agent reinforcement learning for autonomous network security response,” arXiv preprint arXiv:2606.13832, 2026\.

\[12\]	M. Alshiekh, R. Bloem, R. Ehlers, B. Könighofer, S. Niekum, and U. Topcu, “Safe reinforcement learning via shielding,” in *Proc. AAAI Conf. Artif. Intell.*, vol. 32, no. 1, 2018, doi: 10.1609/aaai.v32i1.11797.

\[13\]	J. García and F. Fernández, “A comprehensive survey on safe reinforcement learning,” *J. Mach. Learn. Res.*, vol. 16, no. 42, pp. 1437–1480, 2015\.

\[14\]	J. Achiam, D. Held, A. Tamar, and P. Abbeel, “Constrained policy optimization,” in *Proc. 34th Int. Conf. Mach. Learn. (ICML)*, PMLR, vol. 70, 2017, pp. 22–31.

\[15\]	R. S. Sutton and A. G. Barto, *Reinforcement Learning: An Introduction*, 2nd ed. Cambridge, MA, USA: MIT Press, 2018\.

\[16\]	J. Schulman, F. Wolski, P. Dhariwal, A. Radford, and O. Klimov, “Proximal policy optimization algorithms,” arXiv:1707.06347, 2017\.

\[17\]	J. Schulman, P. Moritz, S. Levine, M. Jordan, and P. Abbeel, “High-dimensional continuous control using generalized advantage estimation,” arXiv:1506.02438, 2015\.

\[18\]	A. Raffin, A. Hill, A. Gleave, A. Kanervisto, M. Ernestus, and N. Dormann, “Stable-Baselines3: Reliable reinforcement learning implementations,” *J. Mach. Learn. Res.*, vol. 22, no. 268, pp. 1–8, 2021\.

\[19\]	Stable-Baselines3 Contrib, “Maskable PPO,” *SB3-Contrib Documentation*. Accessed: Dec. 2026\. \[Online\]. Available: [https\://sb3-contrib.readthedocs.io/en/master/modules/ppo\_mask.html](https://sb3-contrib.readthedocs.io/en/master/modules/ppo_mask.html)

\[20\]	M. Towers et al., “Gymnasium: A standard interface for reinforcement learning environments,” arXiv:2407.17032, 2024\.

\[21\]	S. Huang and S. Ontañón, “A closer look at invalid action masking in policy gradient algorithms,” in *Proc. Int. Florida Artif. Intell. Res. Soc. Conf. (FLAIRS)*, vol. 35, 2022, arXiv:2006.14171.

\[22\]	M. Foley, C. Hicks, K. Highnam, and V. Mavroudis, “Autonomous network defence using reinforcement learning,” in *Proc. ACM Asia Conf. Comput. Commun. Secur. (ASIA CCS)*, 2022, pp. 1252–1254, doi: 10.1145/3488932.3527286.

\[23\]	A. Molina-Markham, C. Miniter, B. Powell, and A. Ridley, “Network environment design for autonomous cyberdefense,” arXiv:2103.07583, Mar. 2021\.

\[24\]	K. Hammar, "CSLE: A reinforcement learning platform for autonomous security management," in Proc. Mach. Learn. Syst., vol. 8, 2026, arXiv:2604.15590.

\[25\]	G. Dalal, K. Dvijotham, M. Vecerik, T. Hester, C. Paduraru, and Y. Tassa, “Safe exploration in continuous action spaces,” arXiv:1801.08757, 2018\.

\[26\]	A. W. Goodall and F. Belardinelli, “Approximate model-based shielding for safe reinforcement learning,” in *Proc. 26th Eur. Conf. Artif. Intell. (ECAI)*, Front. Artif. Intell. Appl., vol. 372, 2023, pp. 883–890, doi: 10.3233/FAIA230357.

